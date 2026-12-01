"""Run VeritasPulse FastAPI server via `python -m veritaspulse`."""

import uvicorn

if __name__ == "__main__":
    uvicorn.run("veritaspulse.app:app", host="127.0.0.1", port=8000, reload=False)
