#!/bin/sh
# A fake runsc for the sandboxexec goldens: it logs its arguments and acts
# out run, restore, exec, tar, kill, and delete.
{
  printf 'argv'
  for a in "$@"; do printf ' [%s]' "$a"; done
  printf '\n'
} >> "$FAKE_RUNSC_LOG"
sub=""
while [ $# -gt 0 ]; do
  case "$1" in
    run|restore|exec|kill|delete|tar) sub="$1"; shift; break ;;
    --root) shift 2 ;;
    *) shift ;;
  esac
done
case "$sub" in
  run|restore)
    if [ -n "$FAKE_RUN_FAIL" ]; then echo "fake: $FAKE_RUN_FAIL" >&2; exit 3; fi
    exit 0 ;;
  exec)
    while [ $# -gt 0 ]; do
      case "$1" in
        --internal-pid-file) echo $$ > "$2"; shift 2 ;;
        --user|--exec-path) shift 2 ;;
        --new-pidns) shift ;;
        *) break ;;
      esac
    done
    shift
    case "$1" in
      echo) shift; echo "$@" ;;
      err) shift; echo "$@" >&2 ;;
      exit) exit "$2" ;;
      cat) cat ;;
      kill) kill -9 $$ ;;
    esac
    exit 0 ;;
  tar)
    shift 2
    printf 'TARDATA' > "$1"
    exit 0 ;;
  delete)
    if [ -n "$FAKE_DELETE_FAIL" ]; then exit 1; fi
    exit 0 ;;
esac
exit 0
