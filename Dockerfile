FROM python:3.12-slim

ARG PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /workspace

COPY requirements.txt .
RUN pip install --index-url ${PIP_INDEX_URL} -r requirements.txt

COPY app ./app
COPY target_app ./target_app
COPY knowledge ./knowledge
COPY run_local.py .

RUN mkdir -p /workspace/data /var/log/aegis-target

EXPOSE 8000 8001

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
