FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --upgrade pip && pip install .

RUN useradd -m -u 1000 user
USER user

EXPOSE 7860

CMD ["uvicorn", "veritaspulse.app:app", "--host", "0.0.0.0", "--port", "7860"]
