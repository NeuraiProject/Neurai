#!/usr/bin/env python3
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.

"""During historical download, hand off a stalled headers request."""

import time

from test_framework.mininode import CInv, MsgInv, NetworkThread, NodeConn, NodeConnCB, NODE_WITNESS
from test_framework.test_framework import NeuraiTestFramework
from test_framework.util import assert_equal, p2p_port


class InitialHeadersTest(NeuraiTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1

    def run_test(self):
        node = self.nodes[0]
        now = int(time.time())
        node.setmocktime(now)
        # Only the first peer offers historical blocks. Both other peers
        # can announce the same unknown tip and supply its headers.
        peers = [NodeConnCB() for _ in range(3)]
        for i, peer in enumerate(peers):
            peer.add_connection(NodeConn("127.0.0.1", p2p_port(0), node, peer,
                                         services=NODE_WITNESS | int(i == 0)))
        NetworkThread().start()
        for peer in peers:
            peer.wait_for_verack()
        first, second, third = peers
        first.wait_for_getheaders()
        announcement = MsgInv()
        announcement.inv = [CInv(2, 12345)]
        # No height was advertised on the initial probe. Its response is
        # optional, so the first announcement must still make progress.
        first.send_and_ping(announcement)
        assert_equal(first.last_message["getheaders"].hashstop, 12345)
        second.send_and_ping(announcement)
        assert_equal(second.message_count["getheaders"], 0)
        node.setmocktime(now + 121)
        second.wait_for_getheaders()
        assert_equal(second.last_message["getheaders"].hashstop, 12345)
        third.send_and_ping(announcement)
        assert_equal(third.message_count["getheaders"], 0)
        second.connection.disconnect_node()
        second.wait_for_disconnect()
        third.wait_for_getheaders()
        assert_equal(third.last_message["getheaders"].hashstop, 12345)
        assert_equal(first.message_count["getheaders"], 2)


if __name__ == "__main__":
    InitialHeadersTest().main()
