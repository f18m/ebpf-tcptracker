#!/bin/bash

# NOTE: this script is meant to run inside a docker composition where
#       'http-traffic-server' will resolve to the address of the docker
#       running... well the server :-)

MYIP=$(hostname -i)
MYPID=$$
echo "HTTP TRAFFIC CLIENT: my IP is $MYIP and my PID is $MYPID"

for i in $(seq 1 10000); do
    echo "HTTP TRAFFIC CLIENT: launching an HTTP GET"
    wget -O /tmp/dummy_traffic http-traffic-server
    sleep 3
done
