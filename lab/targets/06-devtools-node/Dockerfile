FROM node:20-slim
# ping/nslookup (명령어 주입 데모용) 설치
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping dnsutils \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY package.json .
RUN npm install --omit=dev
COPY server.js .
EXPOSE 3000
CMD ["node", "server.js"]
