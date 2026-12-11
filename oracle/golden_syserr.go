package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"

	unix "syscall"
	"z.gfire.dev/gvx/pkg/abi/linux/errno"
	"z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/syserr"
)

func init() { registerGolden("syserr", goldenSyserr) }

// syserrErrno extracts the Linux errno from a ToError result.
func syserrErrno(err error) string {
	switch e := err.(type) {
	case nil:
		return "nil"
	case unix.Errno:
		return fmt.Sprint(int(e))
	case *errors.Error:
		return fmt.Sprint(int(e.Errno()))
	default:
		panic(fmt.Sprintf("unexpected ToError type %T", err))
	}
}

// syserrLine describes e as "<hex message> <ToLinux> <ToError errno>".
func syserrLine(e *syserr.Error) string {
	if e == nil {
		return "nil"
	}
	toErr := ""
	if msg := randPanic(func() { toErr = syserrErrno(e.ToError()) }); msg != "-" {
		toErr = "panic:" + hex.EncodeToString([]byte(msg))
	}
	return fmt.Sprintf("%s %d %s", hex.EncodeToString([]byte(e.String())), e.ToLinux(), toErr)
}

// syserrDecls parses the Err variables declared with New or newWithHost in
// the portable and Linux files of pkg/syserr. netstack.go is skipped: its
// messages come from pkg/tcpip, which is not ported yet.
func syserrDecls(w *bufio.Writer) error {
	fset := token.NewFileSet()
	for _, name := range []string{"syserr.go", "host_linux.go"} {
		f, err := parser.ParseFile(fset, filepath.Join("..", ".references", "pkg", "syserr", name), nil, 0)
		if err != nil {
			return err
		}
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.VAR {
				continue
			}
			for _, s := range g.Specs {
				vs := s.(*ast.ValueSpec)
				for i, id := range vs.Names {
					if i >= len(vs.Values) {
						continue
					}
					call, ok := vs.Values[i].(*ast.CallExpr)
					if !ok {
						continue
					}
					fn := call.Fun.(*ast.Ident).Name
					msg, err := strconv.Unquote(call.Args[0].(*ast.BasicLit).Value)
					if err != nil {
						return err
					}
					linux := call.Args[1].(*ast.SelectorExpr).Sel.Name
					host := "-"
					if fn == "newWithHost" {
						host = call.Args[2].(*ast.SelectorExpr).Sel.Name
					}
					fmt.Fprintf(w, "%s %s %s %s %s\n", id.Name, fn, linux, host, hex.EncodeToString([]byte(msg)))
				}
			}
		}
	}
	return nil
}

// goldenSyserr writes:
//
//	decls.txt      <name> <constructor> <linux errno name> <host errno name or -> <hex message>
//	fromhost.txt   <host errno> <IsValid> <syserrLine or panic:<hex>>
//	fromerror.txt  <linux errno> <syserrLine>   FromError(linuxerr error)
//	misc.txt       dynamic errors, panics, and AnnotatedError text
func goldenSyserr(dir string) error {
	var declErr error
	if err := createText(filepath.Join(dir, "decls.txt"), func(w *bufio.Writer) { declErr = syserrDecls(w) }); err != nil {
		return err
	}
	if declErr != nil {
		return declErr
	}
	if err := createText(filepath.Join(dir, "fromhost.txt"), func(w *bufio.Writer) {
		for i := 0; i < 140; i++ {
			line := ""
			if msg := randPanic(func() { line = syserrLine(syserr.FromHost(unix.Errno(i))) }); msg != "-" {
				line = "panic:" + hex.EncodeToString([]byte(msg))
			}
			fmt.Fprintf(w, "%d %t %s\n", i, syserr.IsValid(unix.Errno(i)), line)
		}
	}); err != nil {
		return err
	}
	if err := createText(filepath.Join(dir, "fromerror.txt"), func(w *bufio.Writer) {
		fmt.Fprintf(w, "0 %s\n", syserrLine(syserr.FromError(nil)))
		for i := 1; i < 600; i++ {
			var le *errors.Error
			switch i {
			case 512:
				le = linuxerr.ERESTARTSYS
			case 513:
				le = linuxerr.ERESTARTNOINTR
			case 514:
				le = linuxerr.ERESTARTNOHAND
			case 516:
				le = linuxerr.ERESTART_RESTARTBLOCK
			default:
				if i >= 134 {
					continue
				}
				if randPanic(func() { le, _ = linuxerr.ErrorFromUnix(unix.Errno(i)).(*errors.Error) }) != "-" {
					continue
				}
			}
			fmt.Fprintf(w, "%d %s\n", i, syserrLine(syserr.FromError(le)))
		}
		fmt.Fprintf(w, "%d %s\n", errno.EINTR, syserrLine(syserr.FromError(linuxerr.ErrInterrupted)))
		fmt.Fprintf(w, "%d %s\n", errno.EAGAIN, syserrLine(syserr.FromError(linuxerr.ErrWouldBlock)))
	}); err != nil {
		return err
	}
	return createText(filepath.Join(dir, "misc.txt"), func(w *bufio.Writer) {
		d := syserr.NewDynamic("dynamic \xff", errno.ENOKEY)
		fmt.Fprintf(w, "dynamic %s\n", syserrLine(d))
		fmt.Fprintf(w, "dynamicrestart %s\n", syserrLine(syserr.NewDynamic("restart", errno.ERESTARTSYS)))
		fmt.Fprintf(w, "dynamicnone %s\n", syserrLine(syserr.NewDynamic("none", errno.NOERRNO)))
		fmt.Fprintf(w, "new %s\n", syserrLine(syserr.New("custom", errno.EBADFD)))
		fmt.Fprintf(w, "newbad %s\n", hex.EncodeToString([]byte(randPanic(func() { syserr.New("bad", 134) }))))
		var nilErr *syserr.Error
		fmt.Fprintf(w, "nilstring %s\n", hex.EncodeToString([]byte(nilErr.String())))
		fmt.Fprintf(w, "niltoerror %s\n", syserrErrno(nilErr.ToError()))
		a := syserr.NewAnnotatedError(syserr.ErrBadFD, "fd 7")
		fmt.Fprintf(w, "annotated %s %s\n", hex.EncodeToString([]byte(a.Error())), hex.EncodeToString([]byte(a.GetError().String())))
	})
}
