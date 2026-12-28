#!/bin/sh
# Tests the backup container with Docker: a test server and a throwaway SFTP
# server on a private network, then a backup, retention, a restore drill, the
# schedule and failures. Run it from anywhere:
#
#   sh deploy/backup/test.sh
#
# It publishes no ports, names everything after itself and removes it all at
# the end. Only base images stay in Docker's cache.
set -u

root=$(cd "$(dirname "$0")/../.." && pwd) || exit 1
p=tessera-backup-test-$$
net=$p-net
server_image=$p-server
backup_image=$p-backup
sftp_image=$p-sftp
tmp=$(mktemp -d) || exit 1

cleanup() {
	docker rm -f "$p-loop" "$p-busy" "$p-holder" "$p-server" "$p-sftp" >/dev/null 2>&1
	docker volume rm "$p-data" "$p-state" "$p-secrets" "$p-repo" >/dev/null 2>&1
	docker network rm "$net" >/dev/null 2>&1
	docker image rm "$backup_image" "$server_image" "$sftp_image" >/dev/null 2>&1
	rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

die() {
	echo "FAIL: $*" >&2
	echo "--- server log" >&2
	docker logs --tail 30 "$p-server" >&2
	echo "--- backup output" >&2
	tail -n 40 "$tmp/backup.log" >&2
	exit 1
}

random() {
	head -c "$1" /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'
}

token=$(random 48 | tr -d '_-')
password=$(random 32)

echo "building the images"
docker buildx build --builder default --load -q -t "$server_image" "$root" >/dev/null || die "server image"
# The same context compose.backup.yml passes in, taken from the built image.
docker buildx build --builder default --load -q -t "$backup_image" \
	--build-context "server=docker-image://$server_image" "$root/deploy/backup" >/dev/null || die "backup image"
cat >"$tmp/Dockerfile" <<'DOCKERFILE'
FROM alpine:3
RUN apk add --no-cache openssh-server && ssh-keygen -A \
	&& adduser -D tessera-backup && echo 'tessera-backup:*' | chpasswd -e \
	&& install -d -o tessera-backup -g tessera-backup -m 700 /srv/tessera-backups /home/tessera-backup/.ssh
CMD ["sh", "-c", "echo \"$AUTHORIZED\" >/home/tessera-backup/.ssh/authorized_keys && chown tessera-backup /home/tessera-backup/.ssh/authorized_keys && exec /usr/sbin/sshd -D -e"]
DOCKERFILE
docker buildx build --builder default --load -q -t "$sftp_image" "$tmp" >/dev/null || die "SFTP image"

docker network create --internal "$net" >/dev/null || die "network"

# The secrets, owned by the backup container's user.
docker run --rm --user 0 --entrypoint sh -e PASSWORD="$password" -v "$p-secrets:/s" "$backup_image" -c '
	ssh-keygen -q -t ed25519 -N "" -f /s/ssh_key &&
	printf "%s\n" "$PASSWORD" >/s/password &&
	chown -R 65532:65532 /s && chmod 400 /s/ssh_key /s/password' || die "secrets"
public=$(docker run --rm --user 0 --entrypoint cat -v "$p-secrets:/s:ro" "$backup_image" /s/ssh_key.pub) || die "public key"

# The authorized_keys line of the guide.
docker run -d --name "$p-sftp" --network "$net" --network-alias backup-target \
	-e AUTHORIZED="restrict,command=\"internal-sftp\" $public" \
	-v "$p-repo:/srv/tessera-backups" "$sftp_image" >/dev/null || die "SFTP server"
host_key=$(docker exec "$p-sftp" cat /etc/ssh/ssh_host_ed25519_key.pub) || die "host key"
docker run --rm --user 0 --entrypoint sh -e LINE="backup-target $host_key" -v "$p-secrets:/s" "$backup_image" -c '
	printf "%s\n" "$LINE" >/s/known_hosts && chown 65532:65532 /s/known_hosts' || die "known_hosts"

docker run -d --name "$p-server" --network "$net" --network-alias tessera-server \
	-e TESSERA_BACKUP_TOKEN="$token" -v "$p-data:/data" "$server_image" >/dev/null || die "server"

curl_() {
	docker run --rm --network "$net" --entrypoint curl "$backup_image" -fsS "$@"
}
jq_() {
	docker run --rm -i --entrypoint jq "$backup_image" "$@"
}
api=http://tessera-server:8484/api/v1
curl_ --retry 30 --retry-delay 1 --retry-all-errors "$api/health" >/dev/null || die "server is not up"

# bk runs the backup container once. Extra docker options go in $extra.
extra=
bk() {
	# shellcheck disable=SC2086 # $extra is a list of options.
	docker run --rm --init --network "$net" --hostname tessera-backup \
		--cap-drop ALL --security-opt no-new-privileges \
		-v "$p-data:/data:ro" -v "$p-state:/state" -v "$p-secrets:/secrets:ro" \
		-e TESSERA_BACKUP_TOKEN="$token" \
		-e TESSERA_BACKUP_REPO=sftp:tessera-backup@backup-target:/srv/tessera-backups/repo \
		-e TESSERA_BACKUP_PASSWORD_FILE=/secrets/password \
		-e TESSERA_BACKUP_SSH_KEY_FILE=/secrets/ssh_key \
		-e TESSERA_BACKUP_KNOWN_HOSTS_FILE=/secrets/known_hosts \
		$extra "$backup_image" "$@" >"$tmp/run.log" 2>&1
	bk_status=$?
	cat "$tmp/run.log" >>"$tmp/backup.log"
	return "$bk_status"
}

echo "creating an account, a vault and a file"
code=$(docker logs "$p-server" 2>&1 | sed -n 's/.*Setup code: \([^ ]*\).*/\1/p' | head -n 1)
[ -n "$code" ] || die "no setup code"
account=$(curl_ "$api/auth/signup" -d "{\"email\":\"a@example.com\",\"kdfSalt\":\"$(random 16)\",\"kdf\":{\"alg\":\"argon2id13\",\"memKiB\":65536,\"ops\":3,\"par\":1},\"authKey\":\"$(random 32)\",\"boxPublic\":\"$(random 32)\",\"signPublic\":\"$(random 32)\",\"encPrivateMaster\":\"$(random 136)\",\"encPrivateRecovery\":\"$(random 136)\",\"recoveryAuth\":\"$(random 32)\",\"device\":{\"name\":\"test\",\"platform\":\"linux\"},\"setupCode\":\"$code\"}") || die "signup"
session=$(echo "$account" | jq_ -r .token)
user=$(echo "$account" | jq_ -r .userId)
vault=$(random 16)
curl_ "$api/vaults" -H "Authorization: Bearer $session" -d "{\"id\":\"$vault\",\"encName\":\"$(random 40)\",\"membership\":{\"record\":{\"vaultId\":\"$vault\",\"version\":1,\"prev\":null,\"op\":\"create\",\"userId\":\"$user\",\"role\":\"owner\",\"boxPublic\":\"$(random 32)\",\"signPublic\":\"$(random 32)\"},\"signature\":\"$(random 64)\"},\"epoch\":{\"record\":{\"vaultId\":\"$vault\",\"epoch\":1,\"members\":[\"$user\"],\"envelopeHashes\":{\"$user\":\"$(random 32)\"}},\"signature\":\"$(random 64)\"},\"envelope\":\"$(random 80)\"}" >/dev/null || die "vault"
blob=$(random 16)
curl_ -X PUT "$api/vaults/$vault/blobs/$blob" -H "Authorization: Bearer $session" --data-binary ciphertext >/dev/null || die "blob"
curl_ "$api/vaults/$vault/commit" -H "Authorization: Bearer $session" -d "{\"changes\":[{\"fileId\":\"$(random 16)\",\"baseVersion\":0,\"epoch\":1,\"deleted\":false,\"meta\":\"$(random 90)\",\"contentBlobId\":\"$blob\",\"membershipVersion\":1,\"signature\":\"$(random 64)\"}]}" |
	jq_ -e '.results[0].ok' >/dev/null || die "commit"

# expect checks the server's view of the backups with a jq test.
expect() {
	curl_ "$api/admin/stats" -H "Authorization: Bearer $session" >"$tmp/stats.json" || die "stats"
	jq_ -e ".backup | $1" <"$tmp/stats.json" >/dev/null || die "expected $1, the server has: $(jq_ -c .backup <"$tmp/stats.json")"
}

echo "backup"
bk --now || die "the backup failed"
expect '.lastBackup.ok and (.lastBackup.snapshot | length > 0) and .lastBackup.bytes > 0 and .warning == null'

echo "retention"
for day in 01 02 03 04 05 06 07 08 09 10 11 12 13 14 15 16 17 18 19 20; do
	bk restic backup -q --host tessera --tag tessera --time "2020-01-$day 03:30:00" /data/backup || die "old snapshot"
done
bk --now || die "the second backup failed"
bk restic snapshots --json || die "listing"
# 7 daily, 4 weekly and 6 monthly keep today's (the earlier one of today
# goes), the 20th back to the 15th, the 12th for its week, and the oldest,
# which restic keeps while a rule is not yet full.
days=$(grep '^\[' "$tmp/run.log" | jq_ -r '[.[].time[0:10]] | sort | .[:-1] | join(" ")')
want="2020-01-01 2020-01-12 2020-01-15 2020-01-16 2020-01-17 2020-01-18 2020-01-19 2020-01-20"
[ "$days" = "$want" ] || die "retention kept $days"

echo "restore drill"
bk --drill-now || die "the drill failed"
expect '.lastDrill.ok and .lastDrill.bytes > 0 and .warning == null'
grep -q 'all 1 blobs are there' "$tmp/run.log" || die "the drill did not check the blob"

echo "a drill that must fail: a blob is gone"
docker run --rm --user 0 --entrypoint rm -v "$p-data:/data" "$backup_image" "/data/blobs/$vault/$blob" || die "removing the blob"
bk --now || die "the backup without the blob failed"
bk --drill-now && die "the drill passed without the blob"
expect '.lastDrill.ok == false and (.lastDrill.error | test("missing")) and .warning == "drill_failed"'

echo "an unreachable repository"
extra="-e TESSERA_BACKUP_REPO=sftp:tessera-backup@nowhere.invalid:/repo"
bk --now && die "the backup to nowhere passed"
extra=
expect '.lastBackup.ok == false and (.lastBackup.error | length > 0) and .warning == "failed"'

echo "a repository that is gone"
docker exec "$p-sftp" mv /srv/tessera-backups/repo /srv/tessera-backups/away || die "moving"
bk --now && die "a new repository quietly replaced the old one"
expect '.lastBackup.ok == false and (.lastBackup.error | test("is gone"))'
docker exec "$p-sftp" mv /srv/tessera-backups/away /srv/tessera-backups/repo || die "moving back"

echo "a refused token"
extra="-e TESSERA_BACKUP_TOKEN=$(random 48 | tr -d '_-')"
bk --now && die "the backup with a wrong token passed"
extra=
grep -q 'refused the backup token' "$tmp/run.log" || die "no word of the refused token"
# The report is refused too, which the log must say.
grep -q 'could not report' "$tmp/run.log" || die "no word of the refused report"

echo "a server busy with another backup"
# Holds the server's own backup lock, so the copy endpoint answers 409.
docker run -d --name "$p-busy" --user 65532:65532 -v "$p-data:/data" \
	--entrypoint flock "$backup_image" /data/backup.lock sleep 300 >/dev/null || die "lock holder"
sleep 3
bk --now && die "the backup passed while the server was busy"
expect '.lastBackup.ok == false and (.lastBackup.error | test("busy"))'
docker rm -f "$p-busy" >/dev/null || die "lock holder"

echo "removing old backups fails"
# A second restic in the middle of a backup: a new backup can still be
# saved, but forget cannot lock the repository.
docker run -d --name "$p-holder" --network "$net" --hostname tessera-holder -v "$p-secrets:/secrets:ro" \
	-e RESTIC_REPOSITORY=sftp:tessera-backup@backup-target:/srv/tessera-backups/repo \
	-e RESTIC_PASSWORD_FILE=/secrets/password --entrypoint sh "$backup_image" -c \
	'sleep 90 | restic -o "sftp.args=-i /secrets/ssh_key -o UserKnownHostsFile=/secrets/known_hosts" backup --stdin --host other --tag other' \
	>/dev/null || die "second restic"
n=0
until bk restic list locks --no-lock && grep -Eq '^[0-9a-f]{64}$' "$tmp/run.log"; do
	n=$((n + 1))
	[ "$n" -lt 30 ] || die "the second restic took no lock"
	sleep 1
done
bk --now && die "the run passed although old backups could not be removed"
expect '.lastBackup.ok == false and (.lastBackup.error | test("removing old ones failed")) and (.lastBackup.snapshot | length > 0)'
docker wait "$p-holder" >/dev/null
docker rm "$p-holder" >/dev/null

echo "the schedule"
curl_ -X POST "$api/admin/backup-status" -H "Authorization: Bearer $token" \
	-d '{"kind":"backup","ok":false,"at":1,"bytes":0,"snapshot":"","error":"marker"}' >/dev/null || die "marker"
docker run --rm --user 0 --entrypoint sh -v "$p-state:/state" "$backup_image" -c '
	rm -f /state/last-night && echo 2000-01 >/state/drill-month && chown 65532:65532 /state/drill-month' || die "state"
at=$(date -u -d '+2 minutes' +%H:%M)
docker run -d --init --name "$p-loop" --network "$net" --hostname tessera-backup \
	-v "$p-data:/data:ro" -v "$p-state:/state" -v "$p-secrets:/secrets:ro" \
	-e TZ=UTC -e TESSERA_BACKUP_TIME="$at" -e TESSERA_BACKUP_TOKEN="$token" \
	-e TESSERA_BACKUP_REPO=sftp:tessera-backup@backup-target:/srv/tessera-backups/repo \
	-e TESSERA_BACKUP_PASSWORD_FILE=/secrets/password \
	-e TESSERA_BACKUP_SSH_KEY_FILE=/secrets/ssh_key \
	-e TESSERA_BACKUP_KNOWN_HOSTS_FILE=/secrets/known_hosts \
	"$backup_image" >/dev/null || die "schedule container"
n=0
until docker logs "$p-loop" 2>&1 | grep -q 'the drill finished'; do
	n=$((n + 1))
	[ "$n" -lt 60 ] || die "no scheduled run: $(docker logs "$p-loop" 2>&1)"
	sleep 5
done
# The missing blob is still missing, so this month's drill fails.
expect '.lastBackup.ok and .lastDrill.ok == false'
docker logs "$p-loop" >>"$tmp/backup.log" 2>&1
timeout 8 docker stop -t 30 "$p-loop" >/dev/null || die "the container does not stop promptly"

echo "secrets"
docker logs "$p-server" >>"$tmp/backup.log" 2>&1
grep -qF -e "$token" -e "$password" "$tmp/backup.log" && die "a secret is in the logs"

echo "PASS"
