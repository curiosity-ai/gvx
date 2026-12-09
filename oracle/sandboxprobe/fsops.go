//go:build linux

package main

// fsOps runs the file operations of `sandboxprobe fs OP...`, for the volume
// cases of the pkg/gvx harness (oracle/golden_gvxboot.go). Each OP is
// KIND:PATH or KIND:PATH:TEXT:
//
//	write:PATH:TEXT   create or truncate PATH and write TEXT
//	append:PATH:TEXT  append TEXT to PATH
//	cat:PATH          print the contents of PATH
//	ls:DIR            print the sorted names in DIR
//	rm:PATH           unlink PATH
//	mkdir:PATH        create the directory PATH
//	statfs:PATH       print the file system magic of PATH
//	big:PATH:N        write N bytes of a fixed pattern and print their sum
//	dial:PATH:TEXT    connect to the Unix socket PATH, send TEXT, half-close,
//	                  and print the reply
//	serve:PATH:N      listen on the Unix socket PATH and answer N connections
//	                  with "guest echo: " and what each sent
//	mode:PATH         print the type and permission bits of PATH
//	tcpecho:PORT:N    listen on 127.0.0.1:PORT and answer N connections
//	                  with "guest tcp echo: " and what each sent
//
// Each line names its operation; errors print as errno numbers.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func fsOps(ops []string) {
	failed := false
	for _, op := range ops {
		parts := strings.SplitN(op, ":", 3)
		kind := parts[0]
		path := ""
		if len(parts) > 1 {
			path = parts[1]
		}
		text := ""
		if len(parts) > 2 {
			text = parts[2]
		}
		var err error
		switch kind {
		case "write":
			err = os.WriteFile(path, []byte(text), 0o644)
			if err == nil {
				fmt.Printf("write %s: %d bytes\n", path, len(text))
			}
		case "append":
			var f *os.File
			f, err = os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
			if err == nil {
				_, err = f.WriteString(text)
				if cerr := f.Close(); err == nil {
					err = cerr
				}
			}
			if err == nil {
				fmt.Printf("append %s: %d bytes\n", path, len(text))
			}
		case "cat":
			var b []byte
			b, err = os.ReadFile(path)
			if err == nil {
				fmt.Printf("cat %s: %q\n", path, b)
			}
		case "ls":
			var es []os.DirEntry
			es, err = os.ReadDir(path)
			if err == nil {
				names := make([]string, 0, len(es))
				for _, e := range es {
					names = append(names, e.Name())
				}
				sort.Strings(names)
				fmt.Printf("ls %s: %s\n", path, strings.Join(names, " "))
			}
		case "rm":
			err = os.Remove(path)
			if err == nil {
				fmt.Printf("rm %s: ok\n", path)
			}
		case "mkdir":
			err = os.Mkdir(path, 0o755)
			if err == nil {
				fmt.Printf("mkdir %s: ok\n", path)
			}
		case "statfs":
			var st unix.Statfs_t
			err = unix.Statfs(path, &st)
			if err == nil {
				fmt.Printf("statfs %s: type %#x\n", path, st.Type)
			}
		case "big":
			var n int
			n, err = strconv.Atoi(text)
			if err == nil {
				b := make([]byte, n)
				for i := range b {
					b[i] = byte(i*13 + i/509)
				}
				err = os.WriteFile(path, b, 0o644)
				if err == nil {
					var got []byte
					got, err = os.ReadFile(path)
					if err == nil {
						sum := sha256.Sum256(got)
						fmt.Printf("big %s: %d bytes sha256 %s\n", path, len(got), hex.EncodeToString(sum[:8]))
					}
				}
			}
		case "dial":
			var c *net.UnixConn
			c, err = net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
			if err == nil {
				_, err = c.Write([]byte(text))
				if err == nil {
					err = c.CloseWrite()
				}
				var reply []byte
				if err == nil {
					reply, err = io.ReadAll(c)
				}
				_ = c.Close()
				if err == nil {
					fmt.Printf("dial %s: %q\n", path, reply)
				}
			}
		case "serve":
			var n int
			n, err = strconv.Atoi(text)
			if err == nil {
				var ln *net.UnixListener
				ln, err = net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
				if err == nil {
					for i := 0; i < n && err == nil; i++ {
						var c *net.UnixConn
						c, err = ln.AcceptUnix()
						if err != nil {
							break
						}
						var got []byte
						got, err = io.ReadAll(c)
						if err == nil {
							_, err = c.Write(append([]byte("guest echo: "), got...))
						}
						_ = c.Close()
						if err == nil {
							fmt.Printf("serve %s: got %q\n", path, got)
						}
					}
					_ = ln.Close()
				}
			}
		case "tcpdial", "udpdial", "httpget":
			// ADDR is ip@port; the dial retries for 20 s, so a tunnel can
			// finish its handshake first.
			err = netOp(kind, strings.Replace(path, "@", ":", 1), text)
		case "tcpecho":
			var n int
			n, err = strconv.Atoi(text)
			if err == nil {
				var ln net.Listener
				ln, err = net.Listen("tcp", "127.0.0.1:"+path)
				if err == nil {
					for i := 0; i < n && err == nil; i++ {
						var c net.Conn
						c, err = ln.Accept()
						if err != nil {
							break
						}
						var got []byte
						got, err = io.ReadAll(c)
						if err == nil {
							_, err = c.Write(append([]byte("guest tcp echo: "), got...))
						}
						_ = c.Close()
						if err == nil {
							fmt.Printf("tcpecho %s: got %q\n", path, got)
						}
					}
					_ = ln.Close()
				}
			}
		case "mode":
			var st unix.Stat_t
			err = unix.Lstat(path, &st)
			if err == nil {
				fmt.Printf("mode %s: %o uid %d gid %d\n", path, st.Mode, st.Uid, st.Gid)
			}
		default:
			err = fmt.Errorf("unknown operation %q", kind)
		}
		if err != nil {
			fmt.Printf("FAIL %s %s: %s\n", kind, path, describe(err))
			failed = true
		}
	}
	fmt.Println("DONE")
	if failed {
		os.Exit(1)
	}
}
