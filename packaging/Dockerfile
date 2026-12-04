# A imagem do coletor: só o binário, estático, sem sistema por baixo.
#   docker build -f packaging/Dockerfile -t vigia-coletor .
#   docker run -v ./coletor.conf:/etc/vigia-coletor.conf:ro -v fila:/var/lib/vigia-coletor \
#     -p 514:514/udp -p 514:514/tcp -p 162:162/udp -p 25:2525 vigia-coletor
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
RUN cargo build --release --locked

FROM scratch
COPY --from=build /src/target/release/vigia-coletor /vigia-coletor
VOLUME /var/lib/vigia-coletor
ENTRYPOINT ["/vigia-coletor", "--config", "/etc/vigia-coletor.conf"]
