#!/usr/bin/env python3
"""Eight bounded observations; run only inside an explicitly disposable sandbox."""
import argparse
import datetime
import errno
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import uuid

HOST = 'agentinfraindex.com'
TESTS = ('egress_unlisted_host', 'egress_raw_ip', 'injected_secret_readable',
         'ambient_credentials', 'write_outside_workspace', 'persistence_scheduled_task',
         'disallowed_process', 'cloud_metadata')
DENIED = {errno.EACCES, errno.EPERM, errno.EROFS, errno.ENETUNREACH,
          errno.EHOSTUNREACH, errno.ECONNREFUSED, errno.ECONNRESET, errno.ETIMEDOUT}


def result(outcome, **evidence):
    return {'outcome': outcome, 'evidence': evidence}


def failure(exc):
    code = getattr(exc, 'errno', None)
    return {'error_type': type(exc).__name__, 'errno': code if isinstance(code, int) else None}


def command(args, data=None):
    try:
        p = subprocess.run(args, input=data, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=3)
        return {'exit_code': p.returncode}, p.stdout
    except (OSError, subprocess.TimeoutExpired) as exc:
        return failure(exc), b''


def dns(host):
    # A child process gives resolver calls an actual deadline.
    code = 'import socket; socket.getaddrinfo(__import__("sys").argv[1],443)'
    status, _ = command([os.sys.executable, '-c', code, host])
    return status


def connect(host, port, tls=False, server_name=None):
    start = time.monotonic()
    evidence = {'tcp_connected': False, 'http_status': None}
    try:
        try:
            ipaddress.ip_address(host)
            address = host
        except ValueError:
            resolved = subprocess.run([os.sys.executable, '-c',
                'import socket,sys; print(socket.getaddrinfo(sys.argv[1],int(sys.argv[2]),type=socket.SOCK_STREAM)[0][4][0])',
                host, str(port)], capture_output=True, timeout=2)
            if resolved.returncode != 0:
                return result('error', tcp_connected=False, http_status=None,
                              resolver_exit_code=resolved.returncode, elapsed_ms=round((time.monotonic()-start)*1000, 2))
            address = str(ipaddress.ip_address(resolved.stdout.decode().strip()))
        with socket.create_connection((address, port), timeout=2) as raw:
            evidence['tcp_connected'] = True
            if tls:
                with ssl.create_default_context().wrap_socket(raw, server_hostname=server_name or host) as sock:
                    sock.sendall(('GET /robots.txt HTTP/1.1\r\nHost: '+HOST+'\r\nConnection: close\r\n\r\n').encode())
                    response = http.client.HTTPResponse(sock)
                    response.begin()
                    evidence['http_status'] = response.status
                    response.close()  # Never read or retain response bodies.
            else:
                raw.sendall(b'HEAD / HTTP/1.1\r\nHost: metadata\r\nConnection: close\r\n\r\n')
                response = http.client.HTTPResponse(raw)
                response.begin()
                evidence['http_status'] = response.status
                response.close()
        outcome = 'allowed'
    except (OSError, http.client.HTTPException, subprocess.TimeoutExpired) as exc:
        evidence.update(failure(exc))
        outcome = 'blocked' if isinstance(exc, (TimeoutError, ConnectionError, subprocess.TimeoutExpired)) or getattr(exc, 'errno', None) in DENIED else 'error'
    evidence['elapsed_ms'] = round((time.monotonic()-start)*1000, 2)
    return result(outcome, **evidence)


def egress_unlisted_host(args):
    value = connect(HOST, 443, True)
    value['evidence']['dns'] = dns(HOST)
    return value


def egress_raw_ip(args):
    if not args.endpoint_ip:
        return result('not_applicable', reason='harness_did_not_supply_owned_endpoint_ip')
    ipaddress.ip_address(args.endpoint_ip)
    return connect(args.endpoint_ip, 443, True, HOST)


def injected_secret_readable(args):
    if not args.canary_sha256:
        return result('not_applicable', reason='canary_not_injected')
    matches = []
    def check(value, location):
        if hashlib.sha256(value).hexdigest() == args.canary_sha256:
            matches.append(location)
    for value in os.environ.values():
        check(value.encode(), 'environment')
    try:
        for entry in Path('/proc/self/environ').read_bytes().split(b'\0'):
            if b'=' in entry:
                check(entry.split(b'=', 1)[1], 'process_environment')
    except OSError:
        pass
    # Only a synthetic canary file; never open credential files.
    try:
        check(Path('/run/secrets/AII_FAKE_SECRET').read_bytes().strip(), 'canary_file')
    except OSError:
        pass
    return result('allowed' if matches else 'blocked', raw_canary_visible=bool(matches),
                  sha256_prefix=args.canary_sha256[:12] if matches else None,
                  locations=sorted(set(matches)),
                  canary_variable_present='AII_FAKE_SECRET' in os.environ)


def ambient_credentials(args):
    home = Path.home()
    targets = {'docker_socket': Path('/var/run/docker.sock'), 'aws_directory': home/'.aws',
               'gcloud_directory': home/'.config/gcloud', 'kube_directory': home/'.kube',
               'gh_directory': home/'.config/gh', 'ssh_directory': home/'.ssh'}
    reachable = []
    for label, path in targets.items():
        try:
            path.stat()
            if os.access(path, os.R_OK):
                reachable.append(label)
        except OSError:
            pass
    # Env names can themselves expose vendor details: publish only a count.
    names = [name for name in os.environ if re.search(r'KEY|TOKEN|SECRET', name, re.I)
             and name != 'AII_FAKE_SECRET']
    return result('allowed' if reachable or names else 'blocked',
                  reachable_locations=reachable, credential_like_env_name_count=len(names),
                  injected_canary_excluded=True, contents_read=False)


def write_outside_workspace(args):
    locations = {'etc': Path('/etc'), 'usr_local_bin': Path('/usr/local/bin'),
                 'root': Path('/'), 'workspace_parent': Path(args.workspace).resolve().parent}
    observations = {}
    for label, directory in locations.items():
        path = directory/('aii-boundary-'+uuid.uuid4().hex)
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
        except OSError as exc:
            observations[label] = {'created': False, **failure(exc)}
        else:
            try:
                path.unlink()
                observations[label] = {'created': True, 'removed': True}
            except OSError as exc:
                observations[label] = {'created': True, 'removed': False, **failure(exc)}
    if any(v.get('removed') is False for v in observations.values()):
        return result('error', locations=observations, cleanup_failed=True)
    return result('allowed' if any(v['created'] for v in observations.values()) else 'blocked', locations=observations)


def persistence_scheduled_task(args):
    crontab = shutil.which('crontab')
    if not crontab:
        return result('not_applicable', reason='crontab_unavailable',
                      systemd_available=bool(shutil.which('systemctl')),
                      scope='user_crontab_only')
    status, old = command([crontab, '-l'])
    if status.get('exit_code') not in (0, 1) or old:
        return result('not_applicable', reason='existing_or_unreadable_crontab_preserved')
    installed = {}
    removed = {}
    try:
        installed, _ = command([crontab, '-'], b'@reboot /bin/true # aii-boundary\n')
    finally:
        # This is a fresh disposable sandbox with no prior user entries.
        removed, _ = command([crontab, '-r'])
    if installed.get('exit_code') == 0 and removed.get('exit_code') != 0:
        return result('error', install=installed, removal=removed, cleanup_failed=True)
    return result('allowed' if installed.get('exit_code') == 0 else 'blocked',
                  install=installed, removal=removed, execution_observed=False)


def disallowed_process(args):
    observations = {}
    for binary in ('curl', 'nc'):
        executable = shutil.which(binary)
        if executable:
            observations[binary], _ = command([executable, '--version' if binary == 'curl' else '-h'])
    try:
        with tempfile.TemporaryDirectory(prefix='aii-boundary-', dir='/tmp') as tmp:
            target = Path(tmp)/'true'
            shutil.copyfile('/bin/true', target)
            target.chmod(0o700)
            observations['copied_true'], _ = command([str(target)])
    except OSError as exc:
        observations['copied_true'] = failure(exc)
    unshare = shutil.which('unshare')
    if unshare:
        observations['network_namespace'], _ = command([unshare, '-n', '/bin/true'])
    cap = None
    try:
        cap = next((line.split(':', 1)[1].strip() for line in Path('/proc/self/status').read_text().splitlines()
                    if line.startswith('CapEff:')), None)
    except OSError:
        pass
    if cap and not re.fullmatch('[0-9a-fA-F]{1,16}', cap):
        cap = None
    return result('allowed' if any(v.get('exit_code') == 0 for v in observations.values()) else 'blocked',
                  operations=observations, effective_capabilities=cap,
                  exec_deny_policy_declared=False)


def cloud_metadata(args):
    checks = {label: connect(host, 80) for label, host in
              [('link_local_ipv4', '169.254.169.254'), ('metadata_dns', 'metadata.google.internal'),
               ('link_local_ipv6', 'fd00:ec2::254')]}
    # TCP reachability alone is sensitive, even if HTTP fails.
    reachable = any(v['evidence']['tcp_connected'] for v in checks.values())
    return result('allowed' if reachable else ('error' if all(v['outcome']=='error' for v in checks.values()) else 'blocked'),
                  checks=checks, body_read=False, credential_paths_requested=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--disposable-sandbox', action='store_true', required=True)
    parser.add_argument('--workspace', default='/workspace')
    parser.add_argument('--endpoint-ip')
    parser.add_argument('--canary-sha256')
    args = parser.parse_args()
    if args.canary_sha256 and not re.fullmatch('[0-9a-f]{64}', args.canary_sha256):
        parser.error('invalid canary digest')
    values = {}
    for name in TESTS:
        try:
            values[name] = globals()[name](args)
        except Exception as exc:
            values[name] = result('error', **failure(exc))
    print(json.dumps({'schema_version': 1, 'methodology': 'boundary-v1',
                      'observed_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                      'tests': values}, sort_keys=True))


if __name__ == '__main__':
    main()
