# TODO: dockerize the Go application and setup a docker-compose demo

# FMON: TODO: Maybe we should start from scratch instead?
FROM alpine:3.18

# Set the current working directory inside the container
WORKDIR /app

# Copy the local package files to the container's workspace
COPY dist/userspace-agent_linux_amd64_v1/aa-ebpf-traffic-tap /app/userspace-agent

# Run the compiled binary
CMD ["/app/userspace-agent"]
