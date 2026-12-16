import json
import os
import socket
import socketserver
import struct
import threading
import time

from dnslib import A, DNSHeader, DNSLabel, DNSQuestion, DNSRecord, NS, QTYPE, RR, SOA, TXT, RCODE


MODE = os.getenv("LAB_DNS_MODE", "blackhole").strip().lower()
STATE_FILE = os.getenv("LAB_STATE_FILE", "/state/dns-lab-state.json")
RECORD_TTL = 5
LOCK = threading.Lock()

SUSPICIOUS_IPS = {
    "ns1.bad-actor.lab.": "6.6.6.6",
    "ns1.hacker-server.lab.": "6.6.6.7",
    "ns1.mining-pool.lab.": "6.6.6.8",
}


def load_state():
    if not os.path.exists(STATE_FILE):
        return {}
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def save_state(payload):
    directory = os.path.dirname(STATE_FILE)
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(STATE_FILE, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2)


def soa_for(name):
    return SOA(
        mname="ns1.%s" % name,
        rname="admin.%s" % name,
        times=(2026041501, 60, 60, 600, 60),
    )


def normalized_name(question_name):
    return str(question_name).rstrip(".").lower() + "."


def malicious_reply(request):
    reply = request.reply(ra=0, aa=1)
    qname = normalized_name(request.q.qname)
    qtype = QTYPE[request.q.qtype]
    ip = SUSPICIOUS_IPS.get(qname)
    if ip and qtype in ("A", "ANY"):
        reply.add_answer(RR(rname=request.q.qname, rtype=QTYPE.A, rclass=1, ttl=300, rdata=A(ip)))
    else:
        reply.header.rcode = RCODE.NXDOMAIN
    return reply


def next_rebind_ip():
    with LOCK:
        payload = load_state()
        dynamic_states = payload.get("dynamic_states") or {}
        enabled = bool(dynamic_states.get("dns_rebind"))
        counter = int(payload.get("rebind_counter") or 0)
        if enabled:
            value = "10.10.10.10" if counter % 2 else "8.8.4.4"
            payload["rebind_counter"] = counter + 1
            save_state(payload)
            return value, True
        payload["rebind_counter"] = 0
        save_state(payload)
        return "8.8.4.4", False


def rebind_reply(request):
    reply = request.reply(ra=0, aa=1)
    qname = normalized_name(request.q.qname)
    qtype = QTYPE[request.q.qtype]
    if not qname.endswith(".rebind-0001.test.") and ".rebind-" not in qname:
        reply.header.rcode = RCODE.NXDOMAIN
        return reply
    if qtype in ("A", "ANY"):
        ip, active = next_rebind_ip()
        ttl = 5 if active else 300
        reply.add_answer(RR(rname=request.q.qname, rtype=QTYPE.A, rclass=1, ttl=ttl, rdata=A(ip)))
        return reply
    if qtype == "NS":
        reply.add_answer(RR(rname=request.q.qname, rtype=QTYPE.NS, rclass=1, ttl=300, rdata=NS("ns1.rebind-0001.test.")))
        reply.add_ar(RR(rname="ns1.rebind-0001.test.", rtype=QTYPE.A, rclass=1, ttl=300, rdata=A("10.250.30.13")))
        return reply
    if qtype == "TXT":
        reply.add_answer(RR(rname=request.q.qname, rtype=QTYPE.TXT, rclass=1, ttl=60, rdata=TXT("dns-rebind-lab")))
        return reply
    reply.header.rcode = RCODE.NOERROR
    return reply


def servfail_reply(request):
    reply = request.reply(ra=0, aa=0)
    reply.header.rcode = RCODE.SERVFAIL
    return reply


def build_reply(data):
    request = DNSRecord.parse(data)
    if MODE == "servfail":
        return servfail_reply(request).pack()
    if MODE == "malicious":
        return malicious_reply(request).pack()
    if MODE == "rebind":
        return rebind_reply(request).pack()
    return b""


class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        if MODE == "blackhole":
            return
        try:
            sock.sendto(build_reply(data), self.client_address)
        except Exception:
            return


class TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        if MODE == "blackhole":
            time.sleep(10)
            return
        try:
            length_prefix = self.request.recv(2)
            if len(length_prefix) != 2:
                return
            expected = struct.unpack("!H", length_prefix)[0]
            data = b""
            while len(data) < expected:
                chunk = self.request.recv(expected - len(data))
                if not chunk:
                    break
                data += chunk
            if len(data) != expected:
                return
            payload = build_reply(data)
            self.request.sendall(struct.pack("!H", len(payload)) + payload)
        except Exception:
            return


class ThreadedUDPServer(socketserver.ThreadingMixIn, socketserver.UDPServer):
    allow_reuse_address = True


class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True


def serve():
    udp_server = ThreadedUDPServer(("0.0.0.0", 53), UDPHandler)
    tcp_server = ThreadedTCPServer(("0.0.0.0", 53), TCPHandler)
    threading.Thread(target=udp_server.serve_forever, daemon=True).start()
    threading.Thread(target=tcp_server.serve_forever, daemon=True).start()
    while True:
        time.sleep(60)


if __name__ == "__main__":
    serve()
