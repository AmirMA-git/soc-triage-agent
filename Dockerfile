FROM python:3.12-slim
WORKDIR /app
COPY aegis/ aegis/
COPY aegis_cli.py pyproject.toml README.md ./
RUN pip install --no-cache-dir .
ENTRYPOINT ["soc-triage"]
CMD ["--help"]
