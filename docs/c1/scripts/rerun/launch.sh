#!/bin/bash
# usage: launch.sh <dir> <limit> <cmd...>  -- runs cmd detached in its own process group, PID file = group leader (timeout)
set -m
dir=$1; limit=$2; shift 2
cd "$dir" || exit 1
nohup timeout "$limit" "$@" > job.log 2> job.err &
echo $! > job.pid
ps -o pid,pgid,etime,args -p $!
