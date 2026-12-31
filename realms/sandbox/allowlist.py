"""mitmproxy addon for the egress proxy of the namespace lyngvi.

Port 8080 serves the runs: HTTPS to the hosts in ALLOW, and to Muninn.
Port 8081 serves prepare Jobs: HTTPS to any public host but the API and Muninn, so without tokens.
Port 8082 serves the runs of the Gleipnir service: HTTPS to the hosts in ALLOW. A run sends its run
token with CONNECT, and Gleipnir names its seat, so its placeholder is ignored. An open connection is
checked again every RECHECK seconds and cut when the run has ended.

The files in TOKENS_DIR name the seats: <seat>.claude, and <seat>.muninn for a seat with Muninn.
A run holds only a placeholder with its seat, which becomes the token of that seat. Any other
credential is refused, and a seat without .muninn never gets the token of another.

mitmdump opens only the connections to the API and Muninn; the others pass unread.
Muninn requests go to its Service in plain HTTP, since the public name is the shared ingress.
Every other upstream must have a public address, which is checked where the connection goes.
The log is JSON lines and never holds a token.
"""
import asyncio
import ipaddress
import json
import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.request

from mitmproxy import ctx, http

INTERCEPT = 'api.anthropic.com'
ALLOW = frozenset({INTERCEPT, 'pypi.org', 'files.pythonhosted.org', 'proxy.golang.org', 'sum.golang.org'})
RUNS_PORT, PREPARE_PORT, GLEIPNIR_PORT = 8080, 8081, 8082
PLACEHOLDER = 'sk-ant-oat01-placeholder-'
MUNINN, MUNINN_PATH = 'memory.progamesigner.dev', '/mcp'
MUNINN_PLACEHOLDER = 'muninn-placeholder-'
MUNINN_METHODS = frozenset({'POST', 'GET', 'DELETE'})  # MCP streamable HTTP
MUNINN_UPSTREAM, MUNINN_UPSTREAM_PORT = 'headless-muninn.default.svc.cluster.local', 8000
RECHECK, UNREACHABLE = 15, 60
SEATS = {}  # client connection id: seat, for the connections that Gleipnir admitted
WATCHERS = set()  # or asyncio could drop a running task


class BadTokens(Exception):
    """Why the tokens cannot be used, without any value or unknown key: that may be a token."""


def load_tokens(folder):
    """({placeholder: token}, {Muninn placeholder: token}) from the files of the mounted Secret."""
    found = {'claude': {}, 'muninn': {}}
    for name in sorted(os.listdir(folder)):
        if name.startswith('.'):  # where the kubelet keeps the mounted version (..data)
            continue
        m = re.fullmatch(r'([a-z0-9][a-z0-9-]{0,62})\.(claude|muninn)', name)
        if not m:
            raise BadTokens('a key is neither <seat>.claude nor <seat>.muninn')
        with open(os.path.join(folder, name)) as f:
            token = f.read().strip()
        if not token:
            raise BadTokens('%s is empty' % name)
        found[m[2]][m[1]] = token
    if not found['claude']:
        raise BadTokens('no seat has a token')
    if set(found['muninn']) - set(found['claude']):
        raise BadTokens('a seat has .muninn but no .claude')
    return ({PLACEHOLDER + seat: t for seat, t in found['claude'].items()},
            {MUNINN_PLACEHOLDER + seat: t for seat, t in found['muninn'].items()})


def log(event, **fields):
    print(json.dumps({'t': round(time.time(), 3), 'event': event, **fields}), flush=True)


try:
    TOKENS, MUNINN_TOKENS = load_tokens(os.environ.get('TOKENS_DIR', '/secrets'))
except Exception as e:  # or mitmdump would proxy without this addon
    log('fatal', why=str(e) if isinstance(e, BadTokens) else type(e).__name__)
    os._exit(1)
log('start', seats=[t[len(PLACEHOLDER):] for t in TOKENS], muninn=[t[len(MUNINN_PLACEHOLDER):] for t in MUNINN_TOKENS])


def _path(req):
    return req.path.split('?', 1)[0][:200]


def allowed(flow, host):
    port = flow.client_conn.sockname[1]
    if port == RUNS_PORT:
        return host in ALLOW or (host == MUNINN and bool(MUNINN_TOKENS))
    if port == GLEIPNIR_PORT:
        return host in ALLOW
    # prepare never reaches the two hosts with tokens, in any spelling (case, trailing dot)
    return port == PREPARE_PORT and host.lower().rstrip('.') not in (INTERCEPT, MUNINN)


def deny(flow, why):
    req = flow.request
    log('deny', why=why, listener=flow.client_conn.sockname[1], method=req.method, host=req.pretty_host, path=_path(req))
    flow.response = http.Response.make(403, b'egress: denied (%s)\n' % why.encode(), {'content-type': 'text/plain'})


def ask_gleipnir(path, token=''):
    """What Gleipnir answers, or None when it refuses. Raises when there is no answer."""
    req = urllib.request.Request(os.environ['GLEIPNIR_URL'] + path, headers={'Authorization': 'Bearer ' + token})
    tls = ssl.create_default_context(cafile=os.environ['GLEIPNIR_CA'])
    try:
        with urllib.request.urlopen(req, timeout=5, context=tls) as r:
            return json.loads(r.read() or b'{}')
    except urllib.error.HTTPError as e:
        if e.code == 401:
            return None
        raise


async def watch(client, run):
    """Cut the connection when its run ends or Gleipnir stays silent. The run token expires earlier."""
    loop = asyncio.get_running_loop()
    path = '/v1/live/%s/%s' % (run['pod_name'], run['pod_uid'])
    deadline, live = loop.time() + UNREACHABLE, True
    while live and client.connected:
        try:
            async with asyncio.timeout_at(deadline):
                await asyncio.sleep(RECHECK)
                live = await asyncio.to_thread(ask_gleipnir, path) is not None
            deadline = loop.time() + UNREACHABLE
        except Exception:
            live = loop.time() < deadline
    if not live:
        log('cut', run=run['run_id'])
        for handler in list(ctx.master.addons.get('proxyserver').connections.values()):
            if handler.client.id == client.id:
                for io in list(handler.transports.values()):
                    if io.writer:
                        io.writer.transport.abort()
    SEATS.pop(client.id, None)


async def admit(flow):
    """Whether Gleipnir knows the run token of this CONNECT."""
    auth = flow.request.headers.pop('proxy-authorization', '')
    try:
        run = await asyncio.to_thread(ask_gleipnir, '/v1/run', auth.removeprefix('Bearer '))
    except Exception:
        deny(flow, 'gleipnir is unavailable')
        return False
    if run is None:
        deny(flow, 'unknown run token')
        return False
    SEATS[flow.client_conn.id] = run['seat']
    task = asyncio.create_task(watch(flow.client_conn, run))
    WATCHERS.add(task)
    task.add_done_callback(WATCHERS.discard)
    return True


async def http_connect(flow):
    req = flow.request
    if not allowed(flow, req.host) or req.port != 443:
        return deny(flow, 'host not on allowlist')
    if flow.client_conn.sockname[1] == GLEIPNIR_PORT and not await admit(flow):
        return
    log('connect', listener=flow.client_conn.sockname[1], host=req.host)


def _rpc_names(content):
    """(methods, tool names) of a JSON-RPC body or batch, for the log only."""
    try:
        body = json.loads(content)
    except ValueError:
        return [], []
    msgs = body if isinstance(body, list) else [body]
    msgs = [m for m in msgs if isinstance(m, dict)][:20]  # enough for the log
    methods = [str(m['method'])[:64] for m in msgs if 'method' in m]
    tools = [str(m['params'].get('name'))[:64] for m in msgs
             if m.get('method') == 'tools/call' and isinstance(m.get('params'), dict)]
    return methods, tools


def muninn_request(flow):
    req = flow.request
    if flow.client_conn.sockname[1] != RUNS_PORT:
        return deny(flow, 'host not on allowlist')
    if req.path != MUNINN_PATH or req.method not in MUNINN_METHODS:
        return deny(flow, 'not the MCP endpoint')
    auth = req.headers.get('authorization') or ''
    placeholder = auth[7:] if auth.startswith('Bearer ') else None
    if placeholder not in MUNINN_TOKENS:
        return deny(flow, 'unknown credential, or a seat without Muninn')
    req.headers['authorization'] = 'Bearer ' + MUNINN_TOKENS[placeholder]
    req.scheme, req.host, req.port = 'http', MUNINN_UPSTREAM, MUNINN_UPSTREAM_PORT
    req.host_header = MUNINN  # setting host changed the header; Muninn expects its public name
    flow.metadata['muninn'] = True
    methods, tools = _rpc_names(req.content) if req.method == 'POST' else ([], [])
    log('muninn', seat=placeholder[len(MUNINN_PLACEHOLDER):], method=req.method, path=_path(req), rpc=methods, tools=tools)


def request(flow):
    req = flow.request
    if req.scheme != 'https' or not allowed(flow, req.pretty_host):
        return deny(flow, 'host not on allowlist')
    gleipnir = flow.client_conn.sockname[1] == GLEIPNIR_PORT
    if gleipnir and flow.client_conn.id not in SEATS:
        return deny(flow, 'no run token')
    if req.pretty_host == MUNINN:
        return muninn_request(flow)
    if req.pretty_host != INTERCEPT:
        return
    if 'x-api-key' in req.headers:
        return deny(flow, 'x-api-key is not allowed')
    auth = req.headers.get('authorization')
    seat = None
    if auth is not None:
        token = auth[7:] if auth.startswith('Bearer ') else None
        if gleipnir:
            token = PLACEHOLDER + SEATS[flow.client_conn.id]
        if token not in TOKENS:
            return deny(flow, 'unknown credential')
        req.headers['authorization'] = 'Bearer ' + TOKENS[token]
        seat = token[len(PLACEHOLDER):]
    flow.metadata['seat'] = seat
    log('swap' if seat else 'noauth', seat=seat, method=req.method, path=_path(req))


async def resolve(host, port):
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [info[4][0] for info in infos]


def public(ip):
    addr = ipaddress.ip_address(ip.split('%', 1)[0])
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global


def refuse(data, why, **fields):
    host, port = data.server.address
    log('deny', why=why, listener=data.client.sockname[1], host=host, port=port, **fields)
    data.server.error = 'egress: %s' % why


async def server_connect(data):
    host, port = data.server.address
    listener = data.client.sockname[1]
    if (host, port) == (MUNINN_UPSTREAM, MUNINN_UPSTREAM_PORT):
        if listener != RUNS_PORT or not MUNINN_TOKENS:
            return refuse(data, 'muninn only for runs')
        return
    try:
        ips = [host] if _is_ip(host) else await resolve(host, port)
    except OSError:
        return refuse(data, 'cannot resolve')
    bad = [ip for ip in ips if not public(ip)]
    if bad or not ips:
        return refuse(data, 'private upstream address', address=(bad or ['none'])[0])
    if host not in (INTERCEPT, MUNINN):
        data.server.address = (ips[0], port)


def _is_ip(host):
    try:
        ipaddress.ip_address(host.split('%', 1)[0])
        return True
    except ValueError:
        return False


QUOTA = {'h5': '5h-utilization', 'h5_reset': '5h-reset', 'd7': '7d-utilization', 'd7_reset': '7d-reset', 'reset': 'reset'}


def quota(seat, status, headers):
    """Log the quota the API reports: numbers and one of three words, no other header text."""
    def number(name):
        try:
            v = float(headers.get('anthropic-ratelimit-unified-' + name))
        except (TypeError, ValueError):
            return None
        return v if 0 <= v < 1e11 else None
    word = headers.get('anthropic-ratelimit-unified-status')
    if seat and word in ('allowed', 'allowed_warning', 'rejected'):
        log('quota', seat=seat, status=status, limit=word, **{k: number(v) for k, v in QUOTA.items()})


def responseheaders(flow):
    if flow.metadata.get('muninn'):
        flow.response.stream = True  # the event stream stays open, so never buffer it


def response(flow):
    if flow.metadata.get('muninn'):
        log('response', host=MUNINN, method=flow.request.method, path=_path(flow.request), status=flow.response.status_code)
    elif flow.request.pretty_host == INTERCEPT and 'seat' in flow.metadata:
        log('response', seat=flow.metadata['seat'], method=flow.request.method, path=_path(flow.request),
            status=flow.response.status_code)
        quota(flow.metadata['seat'], flow.response.status_code, flow.response.headers)
