"""Run from the repo root: python -m server.app (one worker per events DB)."""
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI

from . import mcp_api, mcp_store, plugin_api


@asynccontextmanager
async def lifespan(app: FastAPI):
    with plugin_api.runtime():
        mcp_store.migrate()
        http = mcp_api.transport()
        async with http.router.lifespan_context(http):
            app.state.mcp = mcp_api.MCPGateway(http)
            yield


app = FastAPI(lifespan=lifespan)
app.add_middleware(mcp_api.MCPRoute)
app.include_router(plugin_api.router, prefix="/api/plugins/beszel")
app.include_router(mcp_store.admin, prefix="/api/plugins/beszel")
app.add_api_route("/ping", plugin_api.ping, methods=["GET"])


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=int(os.environ.get("BESZEL_PORT", "9101")))
