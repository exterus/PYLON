#!/usr/bin/env python3
"""Unprivileged shell regression tests; optionally test actual nft in a fresh netns."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = [p for p in (ROOT / 'scripts/pylon-legacy.sh', ROOT / 'modules/wireless/wireless.sh') if p.exists()]
if not SCRIPTS:
    SCRIPTS = [ROOT / 'pylon.sh']

PREAMBLE = r'''
set -euo pipefail
# Only load definitions. The script's CLI entrypoint must be the last line.
[[ "$(tail -n 1 "$1")" == 'main "$@"' ]]
source <(sed '$d' "$1")
'''
MOCK = r'''
nft() {
  printf '%s\n' "$*" >> "$TRACE"
  case "$*" in
    'list tables')
      [[ "$FAIL_STEP" != list ]] || return 70
      printf '%s\n' 'table inet pylon_ingest' 'table inet unrelated'
      if [[ -f "$EXISTS" ]]; then printf '%s\n' 'table inet pylon'; fi
      return 0 ;;
    '-c -f -')
      cat > "$CHECKED"
      [[ "$FAIL_STEP" != check ]] ;;
    '-f -')
      cat > "$APPLIED"
      cmp "$CHECKED" "$APPLIED" || return 71
      [[ "$FAIL_STEP" != apply ]] || return 72
      touch "$EXISTS" ;;
    *) echo "Unexpected nft invocation: $*" >&2; return 73 ;;
  esac
}
exists() { return 0; }
ip() {
  printf 'ip %s\n' "$*" >> "$TRACE"
  if [[ $1 == -o ]]; then
    echo "1: PYLON: <$FLAGS> mtu 1500"
  elif [[ $* == 'link set PYLON up' && $FAIL_STEP == recovery ]]; then
    return 1
  fi
}
nmcli() {
  printf 'nmcli %s\n' "$*" >> "$TRACE"
  if [[ $1 == -g ]]; then echo "$OWNER"; fi
}
macchanger() { return 0; }
iwconfig() { return 0; }
iw() {
  printf 'iw %s\n' "$*" >> "$TRACE"
  [[ "$FAIL_STEP" != mode && "$FAIL_STEP" != recovery ]] || return 74
  printf '%s\n' "${*: -1}" > "$MODE"
}
curr_mode() {
  local mode=managed
  if [[ -f "$MODE" ]]; then mode=$(cat "$MODE"); fi
  echo "confirmed $mode" >> "$TRACE"
  echo "$mode"
}
'''

class Tests(unittest.TestCase):
    def run_case(self, script, command, fail='', existing=False, flags='BROADCAST', owner='yes'):
        with tempfile.TemporaryDirectory() as tmp:
            paths = {k: Path(tmp) / k for k in ('TRACE', 'CHECKED', 'APPLIED', 'EXISTS', 'MODE')}
            if existing:
                paths['EXISTS'].touch()
            env = dict(os.environ, **{k: str(v) for k, v in paths.items()}, FAIL_STEP=fail, FLAGS=flags, OWNER=owner)
            p = subprocess.run(['bash', '-c', PREAMBLE + MOCK + '\n' + command, 'fixture', str(script)], env=env, text=True, capture_output=True, timeout=15)
            read = lambda k: paths[k].read_text() if paths[k].exists() else ''
            return p, read('TRACE'), read('CHECKED'), read('APPLIED')

    def test_static(self):
        for script in [ROOT / 'pylon.sh', *SCRIPTS]:
            with self.subTest(script=script):
                subprocess.run(['bash', '-n', str(script)], check=True)
                source = script.read_text()
                self.assertIsNone(re.search(r'(?im)^\s*flush\s+ruleset\b', source))
                self.assertNotIn('nft -f "$NFT_FILE"', source)

    def test_scoped_transaction(self):
        for script in SCRIPTS:
            for existing in (False, True):
                for state in ('blocked', 'open'):
                    with self.subTest(script=script, existing=existing, state=state):
                        p, trace, checked, applied = self.run_case(script, 'set_wireless_egress ' + state, existing=existing)
                        self.assertEqual(p.returncode, 0, p.stderr)
                        self.assertEqual(trace.splitlines(), ['list tables', '-c -f -', '-f -'])
                        expected = ['create table inet pylon',
                            'add set inet pylon ifaces { type ifname; }',
                            'add chain inet pylon egress_pylon { type filter hook output priority 0; policy accept; }',
                            'add rule inet pylon egress_pylon oifname @ifaces counter drop']
                        if existing:
                            expected.insert(0, 'delete table inet pylon')
                        if state == 'blocked':
                            expected.append('add element inet pylon ifaces { "PYLON" }')
                        self.assertEqual(checked.splitlines(), expected)
                        self.assertEqual(checked, applied)

    def test_failure_stops_before_interface_changes(self):
        for script in SCRIPTS:
            for fail in ('list', 'check', 'apply'):
                for command in ('listen_mode', 'loud_mode'):
                    with self.subTest(script=script, fail=fail, command=command):
                        p, trace, checked, applied = self.run_case(script, command, fail=fail)
                        self.assertNotEqual(p.returncode, 0)
                        self.assertNotIn('ip link set', trace)
                        self.assertNotIn('=>', p.stdout)
                        if fail != 'apply':
                            self.assertEqual(applied, '')

    def test_mode_failure_retains_block(self):
        for script in SCRIPTS:
            for command in ('listen_mode', 'loud_mode'):
                with self.subTest(script=script, command=command):
                    p, trace, checked, applied = self.run_case(script, command, fail='mode')
                    self.assertNotEqual(p.returncode, 0)
                    self.assertIn('add element inet pylon ifaces', applied)
                    self.assertNotIn('ip link set PYLON up', trace)
                    self.assertEqual(trace.splitlines().count('-f -'), 1)
                    self.assertNotIn('=>', p.stdout)

    def test_listen_success(self):
        for script in SCRIPTS:
            p, trace, _, applied = self.run_case(script, 'listen_mode', flags='UP')
            self.assertEqual(p.returncode, 0, p.stderr)
            lines = trace.splitlines()
            self.assertEqual(lines.count('-f -'), 1)
            self.assertIn('add element inet pylon ifaces', applied)
            order = [lines.index(x) for x in ('-f -', 'ip link set PYLON down',
                     'iw dev PYLON set type monitor', 'confirmed monitor', 'ip link set PYLON up')]
            self.assertEqual(order, sorted(order))

    def test_listen_recovery(self):
        for script in SCRIPTS:
            for owner, fail in [('yes', 'mode'), ('no', 'mode'), ('', 'mode'), ('yes', 'recovery')]:
                p, trace, _, applied = self.run_case(script, 'listen_mode', fail,
                                                     flags='BROADCAST,UP,LOWER_UP', owner=owner)
                self.assertEqual(p.returncode, 1)
                self.assertIn('add element inet pylon ifaces', applied)
                self.assertEqual(trace.splitlines().count('-f -'), 1)
                self.assertEqual('ip link set PYLON up' in trace, bool(owner))
                self.assertEqual('managed yes' in trace, owner == 'yes' and fail == 'mode')
                self.assertEqual('skipped or incomplete' in p.stderr, not owner or fail == 'recovery')

    def test_loud_clears_only_after_mode_and_link_are_ready(self):
        for script in SCRIPTS:
            p, trace, checked, applied = self.run_case(script, 'loud_mode', existing=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            entries = trace.splitlines()
            writes = [i for i, v in enumerate(entries) if v == '-f -']
            self.assertEqual(len(writes), 2)
            self.assertLess(writes[0], entries.index('ip link set PYLON down'))
            self.assertLess(entries.index('ip link set PYLON up'), writes[1])
            self.assertNotIn('add element', applied)


def kernel_tests():
    # All writes below run in a new network namespace, not the caller's namespace.
    # If unshare fails, no commands run; do not fall back to the host.
    parent = os.readlink('/proc/self/ns/net')
    kernel = r'''
[[ "$(readlink /proc/self/ns/net)" != "$PYLON_PARENT_NETNS" ]] || exit 90
nft add table inet pylon_ingest
nft add table inet unrelated
nft 'add chain inet unrelated sentinel'
BEFORE=$(nft list table inet unrelated)
INGEST=$(nft list table inet pylon_ingest)
for state in blocked blocked open open blocked; do
  set_wireless_egress "$state"
  [[ "$(nft list table inet unrelated)" == "$BEFORE" ]]
  [[ "$(nft list table inet pylon_ingest)" == "$INGEST" ]]
  if [[ "$state" == blocked ]]; then
    nft get element inet pylon ifaces '{ "PYLON" }' >/dev/null
  else
    [[ "$(nft list set inet pylon ifaces)" != *'"PYLON"'* ]]
  fi
done
'''
    for script in SCRIPTS:
        subprocess.run(['unshare', '--net', '--', 'bash', '-c', PREAMBLE + kernel, 'kernel-test', str(script)], env=dict(os.environ, PYLON_PARENT_NETNS=parent), check=True, timeout=30)
        print('PASS isolated kernel transaction:', script.relative_to(ROOT))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--kernel', action='store_true', help='also use actual nft in an isolated network namespace (requires permission)')
    args = parser.parse_args()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():
        raise SystemExit(1)
    if args.kernel:
        kernel_tests()
