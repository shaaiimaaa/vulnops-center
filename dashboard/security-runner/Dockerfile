FROM python:3.12-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        nmap \
        sudo \
        curl \
        python3 \
        python3-pip \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /scripts /scanners /reports /run/gvmd \
    && echo 'root ALL=(root) NOPASSWD: /usr/bin/nmap' > /etc/sudoers.d/nmap-only \
    && chmod 0440 /etc/sudoers.d/nmap-only \
    && chmod 0777 /reports

COPY requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY server.py /app/server.py

EXPOSE 8082

CMD ["python3", "/app/server.py"]
