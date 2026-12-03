"""Regression tests for the retained native request-plan mismatch trace."""
from __future__ import annotations

import json
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

from bughunt import db, guard, openbot

TRACE = json.loads((Path(__file__).parent / 'fixtures' /
                    'native_plan_trace_T-20261108-166c92.json').read_text())


class RetainedProviderTraceTests(unittest.TestCase):
    def setUp(self):
        self.trace = TRACE
        self.expected = self.trace['canonical_prepare_command']
        self.spec = {
            'task_id': self.trace['task_id'],
            'agent_id': self.trace['agent_id'],
            'delivery_id': self.trace['delivery_id'],
            'target': 'accounts.digicert.com',
            'account': 'pouyabehnia',
            'url': ('https://one.digicert.com/certificate-authority/'
                    'api/v1/ca?sort=status'),
            'method': 'GET', 'headers': {}, 'body': None,
            'max_bytes': 60000, 'follow_redirects': False}

    def test_retained_trace_reconstructs_the_exact_digest_and_plan(self):
        self.assertEqual(guard.request_digest(self.spec),
                         self.trace['request_digest'])
        self.assertEqual(guard.request_plan_command(self.spec), self.expected)

    def test_only_the_real_prepare_tool_attests_the_plan(self):
        matches = [(tool['index'], openbot.shell_command_attests(
            tool['command'], self.expected))
            for tool in self.trace['tools']]
        self.assertEqual(matches, [(0, False), (1, False), (2, True),
                                   (3, False), (4, False), (5, False),
                                   (6, False)])

    def test_printed_or_modified_commands_are_not_receipts(self):
        canonical = self.expected
        executable, *arguments = canonical.split(' ', 1)
        self.assertFalse(openbot.shell_command_attests(
            f'echo {canonical}', canonical))
        self.assertFalse(openbot.shell_command_attests(
            f"printf '%s\\n' {canonical}", canonical))
        self.assertFalse(openbot.shell_command_attests(
            canonical.replace('--max-bytes 60000', '--max-bytes 59999'),
            canonical))
        self.assertFalse(openbot.shell_command_attests(
            canonical + ' --extra', canonical))
        self.assertFalse(openbot.shell_command_attests(
            canonical.replace(' --prepare', ''), canonical))
        self.assertFalse(openbot.shell_command_attests(
            f'/bin/sh -c {canonical!r}', canonical))

    def test_native_receipt_reads_the_real_wrapped_provider_call(self):
        tool = next(item for item in self.trace['tools']
                    if item['index'] == 2)
        now = db.utcnow()
        message = {'type': 'assistant', 'content': [{
            'type': 'tool', 'id': tool['key'], 'name': 'shell',
            'time': {'created': now.timestamp() * 1000},
            'state': {'status': 'completed',
                      'input': {'command': tool['command'],
                                'workdir': ('/var/lib/openbot/OpenBot/Agents/'
                                            + self.trace['agent_id'])},
                      'metadata': {'status': 'completed', 'exit': 0}}}]}
        with mock.patch.object(openbot, '_native_provider_messages',
                               return_value=[message]):
            receipt = openbot.native_request_receipt(
                'ses_retained_trace', self.expected,
                now - timedelta(minutes=1))
        self.assertEqual(receipt, tool['key'])

    def test_old_wrapped_receipt_still_requires_fresh_exit_and_delivery(self):
        tool = next(item for item in self.trace['tools']
                    if item['index'] == 2)
        now = db.utcnow()
        message = {'type': 'assistant', 'content': [{
            'type': 'tool', 'id': tool['key'], 'name': 'shell',
            'time': {'created': now.timestamp() * 1000},
            'state': {'status': 'completed',
                      'input': {'command': tool['command']},
                      'metadata': {'status': 'completed', 'exit': 1}}}]}
        with mock.patch.object(openbot, '_native_provider_messages',
                               return_value=[message]):
            self.assertIsNone(openbot.native_request_receipt(
                'ses_retained_trace', self.expected,
                now - timedelta(minutes=1)))
        message['content'][0]['state']['metadata']['exit'] = 0
        with mock.patch.object(openbot, '_native_provider_messages',
                               return_value=[message]):
            self.assertIsNone(openbot.native_request_receipt(
                'ses_retained_trace', self.expected,
                now + timedelta(minutes=1)))


if __name__ == '__main__':
    unittest.main()
