from __future__ import annotations

import socket

from pentest.models.events import EventType
from pentest.sdk.plugin import Plugin
from pentest.sdk.context import PluginContext


class DnsEnum(Plugin):
    id = "discovery.dns-enum"
    capabilities = ["dns.discovery", "host.discovery"]

    def execute(self, ctx: PluginContext) -> dict:
        host = ctx.inputs.get("host") or ctx.target
        records: dict[str, list[str]] = {"A": [], "AAAA": [], "CNAME": []}
        for record_type, rtype in (("A", socket.AF_INET), ("AAAA", socket.AF_INET6)):
            try:
                infos = socket.getaddrinfo(host, None, rtype)
            except socket.gaierror:
                infos = []
            seen: set[str] = set()
            for info in infos:
                addr = info[4][0]
                if addr not in seen:
                    seen.add(addr)
                    records[record_type].append(addr)

        for record_type, values in records.items():
            for value in values:
                ctx.record_evidence(
                    "host",
                    {"domain": host, "record_type": record_type, "value": value},
                )
        ctx.emit(EventType.HOST_DISCOVERED, {"domain": host, "records": records})
        return records
