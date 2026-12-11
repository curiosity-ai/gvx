#!/bin/sh
# Fake runsc for the shimrunsc and shimv1 goldens: records the call and replies from the
# response files r/<command>.<n>.* or r/<command>.*. SELF in a reply becomes
# the pid of the shim.
d=$(dirname "$0")
sub=
for a in "$@"; do
	case "$a" in
	--*) ;;
	*) sub=$a; break ;;
	esac
done
n=$(cat "$d/n.$sub" 2>/dev/null || echo 0)
n=$((n + 1))
echo "$n" > "$d/n.$sub"
log=calls
if [ "$sub" = wait ]; then log=waitcalls; fi
{ printf '%s\n' "$#"; for a in "$@"; do printf '%s\n' "$a"; done; } >> "$d/$log"
r="$d/r/$sub.$n"
[ -e "$r.code" ] || r="$d/r/$sub"
prev=
for a in "$@"; do
	case "$prev" in
	--pid-file) if [ -e "$r.pid" ]; then sed "s/SELF/$PPID/" "$r.pid" > "$a"; fi ;;
	--internal-pid-file) if [ -e "$r.ipid" ]; then cat "$r.ipid" > "$a"; fi ;;
	esac
	prev=$a
done
if [ -e "$r.stdin" ]; then cat > "$d/got.stdin"; fi
if [ "$sub" = wait ] && [ ! -e "$d/r/wait.$n.code" ]; then
	while [ ! -e "$d/exit" ]; do sleep 0.01; done
	r="$d/r/wait"
fi
if [ -e "$r.out" ]; then sed "s/SELF/$PPID/g" "$r.out"; fi
if [ -e "$r.err" ]; then cat "$r.err" >&2; fi
if [ -e "$r.code" ]; then exit "$(cat "$r.code")"; fi
exit 0
