FROM python:3.12-slim

RUN apt-get update -qq && apt-get install -y -qq git && rm -rf /var/lib/apt/lists/*

WORKDIR /srv/git-compose
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY git_compose.py server.py ./
COPY static ./static

RUN chmod +x git_compose.py && ln -s /srv/git-compose/git_compose.py /usr/local/bin/git-compose

ENV REPO_DIR=/data/repo
EXPOSE 8000

CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8000"]
