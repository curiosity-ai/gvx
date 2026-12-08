package main

// Golden scripts for pkg/sentry/fsimpl/user. The step runs in a go test
// process (golden_fsuser.go) so the oracle binary does not link the kernel
// package. Commands extend the tmpfs interpreter:
//
//	ufile <path> <mode> <data>            create a file with data and mode
//	home <uid> <env,env|->                MaybeAddExecUserHome
//	ids <user>                            GetExecUIDGIDFromUser
//	pw <data> <user>                      FindUIDGIDInPasswd over data
//	grp <data> <group>                    FindGroupInGroupFile over data
//	resolve <file> <argv0> <wd> <PATH>    ResolveExecutablePath
//
// '-' means an empty value (no PATH variable for resolve) and '' an empty
// string. Data is '-' or '+'-joined segments: txt:<text> (escapes \n \r \t
// \s for space, \\ and \xHH), hex:<hex>, and rep:<n>:<hexbyte>.

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/user"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// fuData decodes a data argument.
func fuData(s string) []byte {
	if s == "-" {
		return nil
	}
	var out []byte
	for _, seg := range strings.Split(s, "+") {
		switch {
		case strings.HasPrefix(seg, "txt:"):
			t := seg[4:]
			for i := 0; i < len(t); i++ {
				if t[i] != '\\' {
					out = append(out, t[i])
					continue
				}
				i++
				switch t[i] {
				case 'n':
					out = append(out, '\n')
				case 'r':
					out = append(out, '\r')
				case 't':
					out = append(out, '\t')
				case 's':
					out = append(out, ' ')
				case '\\':
					out = append(out, '\\')
				case 'x':
					v, err := strconv.ParseUint(t[i+1:i+3], 16, 8)
					if err != nil {
						panic(err)
					}
					out = append(out, byte(v))
					i += 2
				default:
					panic("bad escape in " + seg)
				}
			}
		case strings.HasPrefix(seg, "hex:"):
			b, err := hex.DecodeString(seg[4:])
			if err != nil {
				panic(err)
			}
			out = append(out, b...)
		case strings.HasPrefix(seg, "rep:"):
			p := strings.Split(seg, ":")
			n, err := strconv.Atoi(p[1])
			if err != nil {
				panic(err)
			}
			b, err := hex.DecodeString(p[2])
			if err != nil {
				panic(err)
			}
			out = append(out, bytes.Repeat(b, n)...)
		default:
			panic("bad data segment " + seg)
		}
	}
	return out
}

func fuErr(err error) string {
	var re user.ExecutableResolveError
	if errors.As(err, &re) {
		return "exec-err " + err.Error()
	}
	return "err " + err.Error()
}

type fuState struct {
	tf *tmpfsState
}

func (fu *fuState) run(line string) string {
	f := strings.Fields(line)
	st := fu.tf.vt
	if st == nil {
		return fu.tf.run(line)
	}
	ctx := st.ctx
	switch f[0] {
	case "ufile":
		mode := vtOct(f[2])
		fd, err := st.vfs.OpenAt(ctx, st.creds, st.vtPop(f[1], true, nil), &vfs.OpenOptions{Flags: linux.O_WRONLY | linux.O_CREAT | linux.O_TRUNC, Mode: linux.FileMode(mode)})
		if err != nil {
			return vtErr(err)
		}
		defer fd.DecRef(ctx)
		if data := fuData(f[3]); len(data) > 0 {
			if _, err := fd.PWrite(ctx, usermem.BytesIOSequence(data), 0, vfs.WriteOptions{}); err != nil {
				return vtErr(err)
			}
		}
		return vtErr(fd.SetStat(ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: uint16(mode)}}))
	case "home":
		envv := []string{}
		if f[2] != "-" {
			envv = strings.Split(f[2], ",")
		}
		out, err := user.MaybeAddExecUserHome(ctx, st.nss[st.cur], auth.KUID(vtInt(f[1])), envv)
		if err != nil {
			return fuErr(err)
		}
		return "ok " + strings.Join(out, ",")
	case "ids":
		uid, gid, err := user.GetExecUIDGIDFromUser(ctx, st.nss[st.cur], vtPathArg(f[1]))
		if err != nil {
			return fuErr(err)
		}
		return fmt.Sprintf("ok uid=%d gid=%d", uid, gid)
	case "pw":
		uid, gid, err := user.FindUIDGIDInPasswd(bytes.NewReader(fuData(f[1])), vtPathArg(f[2]))
		if err != nil {
			return fuErr(err)
		}
		return fmt.Sprintf("ok uid=%d gid=%d", uid, gid)
	case "grp":
		gid, err := user.FindGroupInGroupFile(bytes.NewReader(fuData(f[1])), vtPathArg(f[2]))
		if err != nil {
			return fuErr(err)
		}
		return fmt.Sprintf("ok gid=%d", gid)
	case "resolve":
		arg := func(s string) string {
			if s == "-" {
				return ""
			}
			return vtPathArg(s)
		}
		args := &kernel.CreateProcessArgs{
			Filename:         arg(f[1]),
			WorkingDirectory: arg(f[3]),
			Envv:             []string{"X=1"},
			Credentials:      st.creds,
			MountNamespace:   st.nss[st.cur],
		}
		if f[2] != "-" {
			args.Argv = []string{vtPathArg(f[2])}
		}
		if f[4] != "-" {
			args.Envv = append(args.Envv, "PATH="+vtPathArg(f[4]))
		}
		p, err := user.ResolveExecutablePath(ctx, args)
		if err != nil {
			return fuErr(err)
		}
		return "ok " + p
	}
	return fu.tf.run(line)
}

func fuScripts() string {
	var b strings.Builder
	fu := &fuState{tf: &tmpfsState{}}
	for _, line := range strings.Split(strings.TrimSpace(fsuserScript), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fmt.Fprintf(&b, "%s => %s\n", line, fu.run(line))
	}
	if fu.tf.mf != nil {
		fu.tf.mf.Destroy()
	}
	return b.String()
}

func TestGoldenFsUser(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_FSUSER")
	if dir == "" {
		t.Skip("GVX_GOLDEN_FSUSER not set")
	}
	var outs []string
	for run := 0; run < 3; run++ {
		outs = append(outs, fuScripts())
		if outs[run] != outs[0] {
			t.Fatalf("fsuser scripts are not deterministic: run %d differs", run)
		}
	}
	if err := createText(filepath.Join(dir, "scripts.txt"), func(w *bufio.Writer) {
		w.WriteString(outs[0])
	}); err != nil {
		t.Fatal(err)
	}
}

const fsuserScript = `
newtf 1073741824
mkdir /etc 0755
tmount /etc ''
mkdir /bin 0755
tmount /bin ''
mkdir /usr 0755
mkdir /usr/bin 0755
tmount /usr/bin ''

# Numeric users and groups without /etc/passwd.
home 0 -
home 5 A=1,HOME=/x,B=2
ids root
ids ''
ids 1000
ids +1000
ids 1000:2000
ids 1000:wheel
ids root:+7
ids +5:-0
ids -1
ids 4294967295
ids 4294967296
ids 1:4294967295
ids 1:99999999999
ids a:b:c

# A passwd file but no group file.
ufile /etc/passwd 0644 txt:root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\nuser:x:1000:1001::/home/user:\nnohome:x:1002:1002:::/bin/sh\n
home 0 -
home 1000 A=1
home 1002 -
home 4242 -
home 65534 HOME=
ids root
ids nobody
ids user
ids 1000
ids 1002
ids missing
ids 77
ids user:wheel
ids user:42

# A group file.
ufile /etc/group 0644 txt:#\scomment\nroot:x:0:\n\swheel\s:x:10:user\nstaff:x:\x2b20:\nbad:x:abc:\nshort\nreserved:x:4294967295:\n
ids user:wheel
ids user:staff
ids nobody:root
ids user:bad
ids user:short
ids user:reserved
ids user:none
ids user:-3
ids 9:''

# Loose passwd parsing for HOME.
ufile /etc/passwd 0644 txt:\n\s\s\nshort:1000\nx:y:abc:1:2:/abc\nuser:x:1000\r\nfull:x:\x2b1001:1:2:/plus\ndup:x:1003:1:2:/first\ndup2:x:1003:1:2:/second\nextra:x:1004:1:2:/extra:sh:more:fields\nsp:x:\s1005:1:2:/sp\n
home 1000 -
home 1001 -
home 1003 -
home 1004 -
home 1005 -
home 0 -

# HOME lookups that fall back to the default.
mkdir /etc/d 0755
ufile /etc/passwd 0000 txt:user:x:1000:1000::/home/user:\n
home 1000 -
as user
home 1000 -
ids 1000
ids user
ids user:wheel
as root
unlink /etc/passwd
home 1000 -
mkdir /etc/passwd 0755
home 1000 -
ids user
rmdir /etc/passwd
symlink /etc/real /etc/passwd
ufile /etc/real 0644 txt:user:x:1000:1000::/home/link:\n
home 1000 -
ids user
unlink /etc/passwd

# Long lines in passwd: 65536 bytes with the newline fit, more do not.
ufile /etc/passwd 0644 rep:65535:61+txt:\nuser:x:1000:1000::/long:\n
home 1000 -
ufile /etc/passwd 0644 rep:65536:61+txt:\nuser:x:1000:1000::/long:\n
home 1000 -
ufile /etc/passwd 0644 txt:a\n+rep:65535:62+txt:\nuser:x:1000:1000::/long2:
home 1000 -
ufile /etc/passwd 0644 rep:65535:62
home 1000 -
ufile /etc/passwd 0644 txt:user:x:1000:1000::/h:\n+rep:65536:62
home 1000 -
ufile /etc/passwd 0644 txt:user:x:1000:1000::/h:\n+rep:65535:62
home 1000 -
ufile /etc/passwd 0644 txt:u:x:1000:1:2:\xc2\xa0/nbsp\xc2\xa0\n
home 1000 -
ufile /etc/passwd 0644 txt:u:x:1000:1:2:/sp\xe3\x80\x80\x20\n
home 1000 -

# FindUIDGIDInPasswd over in-memory data.
pw - root
pw - 12:34
pw - +12:+34
pw - name:34
pw - 12:name
pw - -12
pw txt:root:x:0:0:root:/root:/bin/bash\n root
pw txt:root:x:0:0:root:/root:/bin/bash\n 0
pw txt:root:x:0:0:root:/root:/bin/bash\n +0
pw txt:a:x:1:2:g:/h:/s\nb:x:3:4:g:/h:/s\n b
pw txt:a:x:1:2:g:/h:/s\nb:x:3:4:g:/h:/s\n 3
pw txt:a:x:1:2:g:/h:/s\nb:x:3:4:g:/h:/s\n 3:9
pw txt:a:x:1:2:g:/h:/s\nb:x:3:4:g:/h:/s\n b:9
pw txt:#\sc\n\na:x:1:2:g:/h:/s\n a
pw txt:a:x:1:2:g:/h\nb:x:3:4:g:/h:/s\n b
pw txt:a:x:1:2:g:/h\nb:x:3:4:g:/h:/s\n 5:6
pw txt:a:x:1:2:g:/h\n a
pw txt:a:x:1:2:g:/h\n 1
pw txt:a:x:1:2:g:/h:/s:extra\n a
pw txt:a::1:2:::\n a
pw txt:a:x::2:g:/h:/s\n a
pw txt:a:x:1::g:/h:/s\n a
pw txt::x:1:2:g:/h:/s\n a
pw txt:a:x:1:2:g::/s\n a
pw txt:a:x:1:2:g::/s\n 7:8
pw txt:b:x:::g:/h:/s\na:x:1:2:g:/h:/s\n a
pw txt:a:x:z:2:g:/h:/s\n a
pw txt:a:x:1:z:g:/h:/s\n a
pw txt:a:x:\x2b1:2:g:/h:/s\n a
pw txt:a:x:4294967295:2:g:/h:/s\n a
pw txt:a:x:1:4294967295:g:/h:/s\n a
pw txt:a:x:1:2:g:/h:/s\n -1
pw txt:a:x:1:2:g:/h:/s\n 4294967295
pw txt:a:x:1:2:g:/h:/s\r\n a
pw txt:\x20\ta:x:1:2:g:/h:/s\x20\x20\n a
pw txt:a:x:1:2:g:/h:/s a
pw rep:65535:61+txt:\na:x:1:2:g:/h:/s\n a
pw rep:65536:61+txt:\na:x:1:2:g:/h:/s\n a
pw rep:65536:61+txt:\na:x:1:2:g:/h:/s\n 5:6
pw txt:a:x:1:2:g:/h:/s\n ''
pw txt::x:1:2:g:/h:/s\n ''
pw txt:\xff:x:1:2:g:/h:/s\n a

# FindGroupInGroupFile over in-memory data.
grp - 42
grp - +42
grp - -1
grp - +-1
grp - 4294967295
grp - 4294967296
grp - staff
grp - ''
grp txt:wheel:x:10:a,b\n wheel
grp txt:#wheel:x:1\nwheel:x:\x2b11\n wheel
grp txt:wheel\n wheel
grp txt:wheel:x\n wheel
grp txt:wheel:x:\n wheel
grp txt:wheel:x:abc\n wheel
grp txt:wheel:x:4294967295\n wheel
grp txt:wheel:x:-1\n wheel
grp txt:\n\n\swheel:x:12:\r\n wheel
grp txt:wheel:x:13 wheel
grp txt:other:x:1\nwheel:x:14:\nwheel:x:15:\n wheel
grp rep:65535:61+txt:\nwheel:x:7\n wheel
grp rep:65536:61+txt:\nwheel:x:7\n wheel
grp txt:wheel:x:7\n+rep:70000:61 wheel
grp txt:\xc2\xa0wheel:x:8\xc2\xa0\n wheel
grp txt::x:9:\n ''

# ResolveExecutablePath.
ufile /bin/sh 0755 txt:#!\n
ufile /bin/noexec 0644 -
ufile /usr/bin/noexec 0644 -
ufile /usr/bin/tool 0755 -
ufile /usr/bin/sh 0755 -
ufile /usr/bin/private 0700 -
ufile /usr/bin/loop 0755 -
symlink loop /bin/loop
symlink /usr/bin/tool /bin/tl
mkdir /bin/dir 0755
resolve - - - -
resolve '' - - -
resolve - '' - -
resolve /abs/x - - -
resolve /abs/../x - - /bin
resolve - /a - -
resolve - a/b - -
resolve - a/b /w -
resolve - a/../../b /w/v -
resolve - a/b rel -
resolve - ./x /w -
resolve x/ - /w/ -
resolve sh - - /bin:/usr/bin
resolve sh - - /usr/bin:/bin
resolve - sh - /bin
resolve tool - - rel:/bin:/usr/bin
resolve tool - - rel:.:/usr/bin/
resolve tool - - /usr//bin/../bin
resolve missing - - /bin
resolve missing - - /bin:/usr/bin:/etc
resolve noexec - - /bin:/usr/bin
resolve noexec - - /bin:/nowhere
resolve sh - - -
resolve sh - - ''
resolve sh - - :
resolve sh - - rel:other
resolve x - - /etc/group:/bin
resolve loop - - /bin:/usr/bin
resolve loop - - /usr/bin:/bin
resolve tl - - /bin
resolve dir - - /bin:/usr/bin
resolve private - - /usr/bin
as user
resolve private - - /usr/bin:/bin
resolve sh - - /usr/bin
resolve noexec - - /usr/bin:/missing
as root
chmod /usr/bin 0700
as user
resolve sh - - /usr/bin:/bin
resolve tool - - /usr/bin:/bin
as root
chmod /usr/bin 0755
resolve private - - /usr/bin
`
