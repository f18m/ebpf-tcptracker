# Use an official Python runtime as a parent image
FROM alpine:3.18

# Set the working directory in the container
WORKDIR /app

COPY the_very_complex_client.sh /app
RUN chmod a+x /app/*.sh

RUN apk add bash wget

CMD ["/bin/bash", "/app/the_very_complex_client.sh"]
