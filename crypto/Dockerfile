FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /scirf-crypto ./cmd/scirf-crypto

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /scirf-crypto /scirf-crypto
EXPOSE 8090
ENTRYPOINT ["/scirf-crypto"]
CMD ["serve", "-addr", "0.0.0.0:8090"]
