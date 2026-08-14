# Imagen de runtime solamente - ver config-server/Dockerfile para el porque.
FROM eclipse-temurin:21-jre-alpine
WORKDIR /app
COPY target/api-gateway.jar app.jar
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "app.jar"]
