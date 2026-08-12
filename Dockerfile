FROM python:3.13-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY autofix_agent ./autofix_agent
COPY policies ./policies
RUN pip install --no-cache-dir .

ENTRYPOINT ["python", "-m", "autofix_agent"]
