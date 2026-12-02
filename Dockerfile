FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml README.md ./
COPY ghostkey/ ./ghostkey/

RUN pip install --no-cache-dir . && \
    useradd --create-home --shell /bin/bash auditor

USER auditor

ENTRYPOINT ["ghostkey"]
CMD ["--help"]
