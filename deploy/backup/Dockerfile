# The backup container: restic, the run.sh script and the server's binary,
# which checks restored databases.
#
# "server" is not an image on a registry. It is the image of the server
# service, built from the Dockerfile at the top of the repository and passed
# in by compose.backup.yml (additional_contexts), so both containers run the
# same build.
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
