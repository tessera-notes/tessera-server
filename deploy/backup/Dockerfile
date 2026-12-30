# The backup container: restic, the run.sh script and the server's binary,
# which checks restored databases.
#
# SERVER_IMAGE is the published server image of the same version
# (compose.backup.yml). compose.build.yml replaces it with the server built
# from this checkout, so both containers always run the same build.
ARG SERVER_IMAGE=ghcr.io/tessera-notes/tessera-server:latest
FROM ${SERVER_IMAGE} AS server

FROM restic/restic:0.20.0
RUN apk add --no-cache curl jq openssh-client tzdata
# 65532 is the server's user: the database copy is readable by it alone. ssh
# needs the user to have a name. A new volume copies a folder's ownership.
RUN addgroup -g 65532 backup \
	&& adduser -D -u 65532 -G backup backup \
	&& mkdir -p /data /state /restore /secrets \
	&& chown 65532:65532 /data /state /restore
COPY --from=server /usr/local/bin/tessera-server /usr/local/bin/tessera-server
COPY --chmod=755 run.sh /usr/local/bin/run.sh
ENV HOME=/home/backup
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/run.sh"]
