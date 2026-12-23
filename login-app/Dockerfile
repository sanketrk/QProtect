FROM gradle:9.1.0-jdk25 AS build
WORKDIR /workspace
COPY gradlew .
COPY gradle gradle
COPY settings.gradle build.gradle ./
COPY src ./src
RUN chmod +x gradlew && ./gradlew --no-daemon -x test bootJar

FROM eclipse-temurin:25-jre
RUN useradd --uid 1001 --create-home --home-dir /app app
USER 1001
WORKDIR /app
COPY --from=build /workspace/build/libs/login-app-0.1.0-SNAPSHOT.jar app.jar
EXPOSE 8080
CMD ["java", "-jar", "/app/app.jar"]
