#!/bin/bash
# start_flora.sh
# Cleanly starts the FloRa Ryu controller and Mininet topology in the right order,
# avoiding the "mn -c kills ryu-manager" trap.

set -e

echo "=== Stopping any old controller ==="
sudo pkill -9 -f ryu-manager 2>/dev/null || true

echo "=== Cleaning old Mininet state ==="
sudo mn -c

echo "=== Starting Ryu controller in background ==="
nohup ryu-manager flora_switch.py ryu.app.ofctl_rest > ryu.log 2>&1 &
disown
sleep 3

echo "=== Confirming controller is alive ==="
if ! pgrep -f ryu-manager > /dev/null; then
    echo "ERROR: controller failed to start. Check ryu.log"
    exit 1
fi
echo "Controller is running (see ryu.log for details)."

echo "=== Starting Mininet topology ==="
sudo mn --custom flora_topo.py --topo floratopo \
    --controller=remote,ip=127.0.0.1,port=6633 --switch ovsk
