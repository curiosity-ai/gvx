#!/bin/sh
# Fake runsc for the runsccmd golden: records the call and prints a reply.
d=$(dirname "$0")
printf '%s\n' "$#" >> "$d/calls"
for a in "$@"; do printf '%s\n' "$a" >> "$d/calls"; done
prev=
for a in "$@"; do
	if [ "$prev" = --process ]; then cat "$a" > "$d/process"; fi
	prev=$a
done
cat > "$d/stdin"
# Field 5 of /proc/self/stat is the process group; Setpgid makes it the pid.
set -- $(cat /proc/$$/stat)
if [ "$5" = $$ ]; then echo leader >> "$d/pgroup"; else echo member >> "$d/pgroup"; fi
cat "$d/resp.out"
cat "$d/resp.err" >&2
if [ -e "$d/hold" ]; then
	# Close the output and stay alive until the driver has read it, so the
	# monitor's Wait cannot close the read end of a stdout pipe early.
	exec >&- 2>&-
	while [ ! -e "$d/release" ]; do sleep 0.01; done
fi
exit $(cat "$d/resp.code")
