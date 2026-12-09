import os, socket, sys
# Sends a new pty master over the console socket, as runsc does.
m, s = os.openpty()
c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
c.connect(sys.argv[1])
socket.send_fds(c, [b"/dev/ptmx"], [m])
c.close()
os.close(m)
os.close(s)
