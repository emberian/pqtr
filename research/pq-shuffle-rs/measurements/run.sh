#!/bin/sh
# Regenerate the saved runs at n = 100. From the crate's directory, on a machine with 8 GB free:
#   sh measurements/run.sh n100 > measurements/n100.out
#   sh measurements/run.sh n100-silent > measurements/n100-silent.out
# Byte counts and step counts are exact and repeat; the times depend on the machine and its load.
set -eu
cargo build --release >&2
one() {
  echo "\$ pq-shuffle $*"
  cargo run --release --quiet -- "$@"
  echo
}
case "$1" in
  n100)
    one 100 4096 40 mac 1
    one 100 4096 40 mac 1 majority
    one 100 4096 40 mac 1 systematic
    one 100 4096 40 mac 1 16 systematic
    one 100 4096 40 mac 1 24 systematic
    one 100 4096 64 mac 1 systematic
    one 100 4096 40 signed 1
    one 100 4096 40 mac 1 fault systematic ;;
  n100-silent)
    one 100 4096 40 mac 1 systematic withhold
    one 100 4096 40 mac 1 majority withhold ;;
  *) echo "n100 or n100-silent" >&2; exit 2 ;;
esac
