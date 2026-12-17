FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system collector \
    && useradd --system --gid collector --home-dir /app --no-create-home collector

WORKDIR /app
COPY requirements.txt .
RUN python -m pip install --no-cache-dir --upgrade "pip>=26.2.0" "setuptools>=84.1.0" \
    && python -m pip install --no-cache-dir -r requirements.txt \
    && python -m pip uninstall --yes pip setuptools
COPY collector.py .

# Copy only the sanitized filesystem so scanners do not inspect replaced base-layer packages.
FROM scratch
COPY --from=runtime / /

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app
USER collector
ENTRYPOINT ["python", "/app/collector.py"]
