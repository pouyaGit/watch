"""Legacy direct transport must be closed before a driver can start."""
import unittest
from unittest import mock
from bughunt import broker


class RequestContextCleanupTests(unittest.TestCase):
    def test_direct_context_rejected_before_driver_start(self):
        with mock.patch('playwright.sync_api.sync_playwright') as factory:
            for state in ({},{'cookies':[],'origins':[]}):
                with self.assertRaisesRegex(RuntimeError,'unguarded_authenticated_transport_disabled'):
                    broker._request_context(state)
            factory.assert_not_called()

    def test_dispose_failure_still_stops_driver(self):
        pw,ctx=mock.Mock(),mock.Mock()
        ctx.dispose.side_effect=RuntimeError('dispose failed')
        broker._dispose_request_context(pw,ctx)
        pw.stop.assert_called_once_with()


if __name__=='__main__':unittest.main()
