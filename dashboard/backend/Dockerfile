FROM node:22-alpine
WORKDIR /app
COPY package*.json ./
RUN npm install --omit=dev
COPY server.js scan-job-store.js scan-runner.js voc-data.js tickets.js ./
EXPOSE 8081
CMD ["node", "server.js"]
