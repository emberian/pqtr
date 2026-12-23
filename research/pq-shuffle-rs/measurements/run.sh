#!/bin/sh
# Regenerate the saved runs at n = 100. From the crate's directory, on a machine with 8 GB free:
#   sh measurements/run.sh n100 > measurements/n100.out
#   sh measurements/run.sh n100-silent > measurements/n100-silent.out
#   sh measurements/run.sh blocks > measurements/n100-blocks.out
#   sh measurements/run.sh n1000-blocks > measurements/n1000-blocks.out   (12 parts: about 20 GB at the peak)
# Byte counts and step counts are exact and repeat; the times depend on the machine and its load.
set -eu
cargo build --release >&2
one() {
  echo "\$ pq-shuffle $*"
  cargo run --release --quiet -- "$@"
  echo
}
onet() {
  echo "\$ pq-shuffle $*"
  /usr/bin/time -f "\tMaximum resident set size (kbytes): %M" cargo run --release --quiet -- "$@"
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
  blocks)
    one 100 4096 40 mac 1 systematic
    one 100 4096 40 mac 1 systematic b4
    one 100 4096 40 mac 1 b4
    one 100 4096 40 mac 1 16 systematic b4
    one 100 4096 64 mac 1 systematic b4
    one 100 4096 40 mac 1 systematic withhold b4
    one 100 4096 40 mac 1 fault systematic b4 ;;
  n1000-blocks)
    # As for the switches (n1000.out): the proved layers in 12 parts, and a
    # short run in one part whose seals, paths and roots are one part's.
    onet 1000 4096 40 mac 12 systematic b4
    onet 1000 4096 6x mac 1 systematic b4 ;;
  *) echo "n100, n100-silent, blocks or n1000-blocks" >&2; exit 2 ;;
esac
