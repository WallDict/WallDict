"""Run the WallDict gateway: python -m gateway"""

import os

import uvicorn

if __name__ == "__main__":
    host = os.getenv("WALLDICT_HOST", "127.0.0.1")
    port = int(os.getenv("WALLDICT_PORT", "8000"))
    uvicorn.run("gateway.multimodal_gateway:app", host=host, port=port)
