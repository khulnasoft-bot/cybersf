from __future__ import annotations

from pentest.sdk.context import PluginContext
from pentest.sdk.plugin import Plugin


class MyPlugin(Plugin):
    id = "example.my-plugin"
    capabilities = ["example.capability"]

    def execute(self, ctx: PluginContext) -> dict:
        # ctx.target is the authorized target (already scope-checked).
        # ctx.inputs carries user parameters.
        # ctx.record_evidence(...) stores a normalized observation.
        # ctx.emit("asset.discovered", {...}) publishes an event.
        return {"ok": True}
