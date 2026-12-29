FROM golang:latest
RUN curl -sSL https://example.com/install.sh | sh
COPY . /app
ENV DB_PASSWORD="Pr0d-Adm1n-9xQ2"
ADD https://example.com/agent.tar.gz /opt/agent.tar.gz
RUN chmod -R 777 /app
