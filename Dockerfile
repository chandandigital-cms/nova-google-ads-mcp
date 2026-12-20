FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN useradd --create-home --uid 10001 nova
WORKDIR /app
COPY pyproject.toml alembic.ini ./
COPY nova_ads ./nova_ads
COPY migrations ./migrations
RUN pip install --upgrade pip && pip install .
USER nova
EXPOSE 8000 8001
# The compose file chooses the process: web, mcp, worker or beat.
CMD ["gunicorn", "nova_ads.web:app", "-k", "uvicorn.workers.UvicornWorker", "-w", "3", "-b", "0.0.0.0:8000", "--forwarded-allow-ips", "*", "--timeout", "180"]
