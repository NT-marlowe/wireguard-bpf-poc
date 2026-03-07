#!/usr/bin/env bash
# setup.sh — create/teardown netns + veth pair for the tunnel PoC
set -euo pipefail

NS_LEFT="cryptl"
NS_RIGHT="cryptr"
VETH_LEFT="veth-left"
VETH_RIGHT="veth-right"
IP_LEFT="10.0.0.1/24"
IP_RIGHT="10.0.0.2/24"

teardown() {
    ip netns del "$NS_LEFT" 2>/dev/null || true
    ip netns del "$NS_RIGHT" 2>/dev/null || true
    ip link del "$VETH_LEFT" 2>/dev/null || true
    echo "Teardown complete."
}

setup() {
    # namespaces
    ip netns add "$NS_LEFT"
    ip netns add "$NS_RIGHT"

    # veth pair
    ip link add "$VETH_LEFT" type veth peer name "$VETH_RIGHT"

    # move each end into its namespace
    ip link set "$VETH_LEFT" netns "$NS_LEFT"
    ip link set "$VETH_RIGHT" netns "$NS_RIGHT"

    # configure addresses
    ip netns exec "$NS_LEFT" ip addr add "$IP_LEFT" dev "$VETH_LEFT"
    ip netns exec "$NS_LEFT" ip link set "$VETH_LEFT" up
    ip netns exec "$NS_LEFT" ip link set lo up

    ip netns exec "$NS_RIGHT" ip addr add "$IP_RIGHT" dev "$VETH_RIGHT"
    ip netns exec "$NS_RIGHT" ip link set "$VETH_RIGHT" up
    ip netns exec "$NS_RIGHT" ip link set lo up

    echo "Setup complete."
    echo "  $NS_LEFT: $IP_LEFT on $VETH_LEFT"
    echo "  $NS_RIGHT: $IP_RIGHT on $VETH_RIGHT"
}

case "${1:-}" in
    setup)   setup ;;
    teardown) teardown ;;
    reset)   teardown; setup ;;
    *)
        echo "Usage: $0 {setup|teardown|reset}"
        exit 1
        ;;
esac
