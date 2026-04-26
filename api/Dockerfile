FROM python:3.11-slim
WORKDIR /app
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential cmake \
 && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
# Install CPU-only torch first (~220 MB) to avoid the default CUDA variant (~2 GB).
RUN pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu
RUN pip install --no-cache-dir -r requirements.txt
# Install Playwright browsers (Chromium only — ~170 MB)
RUN python -m playwright install chromium --with-deps 2>/dev/null || true
COPY api/ ./api/
COPY data/ ./data/
COPY extension/ ./extension/
ENV PYTHONUNBUFFERED=1
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000"]
