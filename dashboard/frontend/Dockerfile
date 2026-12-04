FROM node:22-alpine AS build
WORKDIR /app
COPY package*.json ./
RUN npm install
COPY . .
ARG API_BASE_URL=http://localhost:8081/api
ENV API_BASE_URL=${API_BASE_URL}
RUN sed -i "s#http://localhost:8081/api#${API_BASE_URL}#g" src/environments/environment.ts
RUN npm run build -- --configuration production

FROM nginx:1.27-alpine
COPY --from=build /app/dist/frontend/browser /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
