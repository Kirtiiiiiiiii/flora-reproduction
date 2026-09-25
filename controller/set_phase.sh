#!/bin/bash
# set_phase.sh benign|attack
if [[ "$1" != "benign" && "$1" != "attack" ]]; then
    echo "Usage: $0 benign|attack"
    exit 1
fi

echo -n "$1" > /tmp/flora_phase.txt
echo "Phase set to: $1"chmod +x set_phase.sh
