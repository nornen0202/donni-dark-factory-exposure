FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PORT=8080 \
    DATA_DIR=/data

WORKDIR /app
RUN mkdir -p "$DATA_DIR"
COPY exposure ./exposure

EXPOSE 8080
CMD ["python", "-m", "exposure"]
