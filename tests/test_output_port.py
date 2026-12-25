import contextlib
import io
import json
import runpy
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


SCRIPT = Path(__file__).resolve().parents[1] / 'jarm.py'


class FakeSocket:
    def settimeout(self, timeout):
        pass

    def connect(self, address):
        if address[0] == 'unresolved.test':
            raise socket.gaierror('cannot resolve')

    def getpeername(self):
        return ('192.0.2.1', 443)

    def sendall(self, packet):
        pass

    def recv(self, size):
        return b''

    def shutdown(self, how):
        pass

    def close(self):
        pass


def scan(*arguments):
    output = io.StringIO()
    with mock.patch.object(sys, 'argv', [str(SCRIPT), *arguments]), \
            mock.patch('socket.socket', return_value=FakeSocket()), \
            contextlib.redirect_stdout(output):
        runpy.run_path(str(SCRIPT), run_name='__main__')
    return output.getvalue()


class OutputPortTests(unittest.TestCase):
    def test_existing_input_abbreviations_still_work(self):
        with tempfile.TemporaryDirectory() as tmp:
            inputs = Path(tmp) / 'hosts.txt'
            inputs.write_text('example.test,8443\n')
            self.assertIn('Domain: example.test', scan('--in', str(inputs)))
            self.assertIn('Domain: example.test', scan('--i', str(inputs)))

    def test_stdout_default_is_unchanged_and_opt_in_reports_port(self):
        before = scan('-p', '8443', 'example.test')
        self.assertNotIn('Port:', before)
        self.assertIn('Port: 8443\n', scan('--show-port', '-p', '8443', 'example.test'))
        self.assertEqual(before, scan('-p', '8443', 'example.test'))

    def test_json_stdout_reports_port_for_resolved_and_unresolved_hosts(self):
        for host in ('example.test', 'unresolved.test'):
            with self.subTest(host=host):
                default = json.loads(scan('-j', '-p', '8443', host))
                self.assertNotIn('destination_port', default)
                result = json.loads(scan('-j', '--show-port', '-p', '8443', host))
                self.assertEqual(result['destination_port'], 8443)
                self.assertEqual(result['ip'], '192.0.2.1' if host == 'example.test' else None)
                result.pop('destination_port')
                self.assertEqual(result, default)

    def test_files_report_each_input_port_in_csv_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            inputs = Path(tmp) / 'hosts.txt'
            inputs.write_text('example.test,8443\nunresolved.test,9443\n')
            for json_mode in (False, True):
                with self.subTest(json=json_mode):
                    filename = str(Path(tmp) / ('json' if json_mode else 'csv'))
                    options = ['-j'] if json_mode else []
                    scan('-i', str(inputs), '-o', filename, '--show-port', *options)
                    lines = Path(filename + ('.json' if json_mode else '.csv')).read_text().splitlines()
                    if json_mode:
                        records = [json.loads(line) for line in lines]
                        self.assertEqual([record['destination_port'] for record in records], [8443, 9443])
                        self.assertIsNone(records[1]['ip'])
                    else:
                        self.assertEqual([line.split(',')[-1] for line in lines], ['8443', '9443'])
                        self.assertTrue(all(len(line.split(',')[2]) == 62 for line in lines))


if __name__ == '__main__':
    unittest.main()
