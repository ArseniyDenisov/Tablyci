FROM python:3.13-alpine

ENV PYTHONUNBUFFERED=1 \
    APP_ROOT=/app \
    DATA_DIR=/data \
    PORT=8000

WORKDIR /app
COPY . /app

VOLUME /data
EXPOSE 8000

CMD ["python", "server/app.py"]
