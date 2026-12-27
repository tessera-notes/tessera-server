#!/bin/sh
# Tessera's backup container. See docs/self-hosting.md.
#
#   run.sh               back up every night, and check a restore monthly
#   run.sh --now         back up once
#   run.sh --drill-now   check a restore of the latest backup once
#   run.sh restic ...    run restic on the backup repository
#
# Every run reports to the server how it went, also when a step fails. No
# secret is ever printed or put on a command line. Errors are checked step by
# step, so set -e is not used.
set -u
umask 077

SERVER=${TESSERA_BACKUP_SERVER:-http://tessera-server:8484}
DATA=${TESSERA_BACKUP_DATA_DIR:-/data}
STATE=${TESSERA_BACKUP_STATE_DIR:-/state}
DRILL=${TESSERA_BACKUP_DRILL_DIR:-/tmp/drill}
REPO=${TESSERA_BACKUP_REPO:-}
PASSWORD_FILE=${TESSERA_BACKUP_PASSWORD_FILE:-}
KEY_FILE=${TESSERA_BACKUP_SSH_KEY_FILE:-}
KNOWN_HOSTS=${TESSERA_BACKUP_KNOWN_HOSTS_FILE:-}
TIME=${TESSERA_BACKUP_TIME:-03:30}
TOKEN=${TESSERA_BACKUP_TOKEN:-}
# Only this script needs the token, not restic or ssh.
unset TESSERA_BACKUP_TOKEN

# The server keeps the blobs a copy refers to for an hour. A backup that
# took longer than this may lack some of them.
MAX_SECONDS=3300
# How long after a scheduled run failed it is tried once more.
RETRY_SECONDS=${TESSERA_BACKUP_RETRY_SECONDS:-3600}
# A run's exit status: 1, or 7 when trying again cannot help.
FOR_GOOD=7
FAIL_STATUS=1

export RESTIC_REPOSITORY="$REPO"
export RESTIC_PASSWORD_FILE="$PASSWORD_FILE"
export RESTIC_CACHE_DIR="$STATE/cache"

log() {
	printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S %Z')" "$*"
}

# redact hides a password written into an address, as rest: addresses can.
redact() {
	sed 's#://[^/[:space:]]*@#://***@#g'
}

# rs runs restic, telling ssh which key and host key to use.
rs() {
	case $REPO in
	sftp:*)
		restic -o "sftp.args=-i $KEY_FILE -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$KNOWN_HOSTS -o ConnectTimeout=30 -o ServerAliveInterval=60 -o ServerAliveCountMax=5" "$@"
		;;
	*) restic "$@" ;;
	esac
}

# fail ends a run with the text the server is told. Only for use inside one.
fail() {
	printf '%s\n' "$*" | redact >"$WORK/error"
	log "failed: $(cat "$WORK/error")" >&2
	exit "$FAIL_STATUS"
}

# fail_for_good is fail for what stays wrong until someone changes it.
fail_for_good() {
	FAIL_STATUS=$FOR_GOOD
	fail "$@"
}

# try runs a command, keeping its output in $WORK/out and $WORK/err and
# showing its messages in the log. It returns the command's exit code.
try() {
	"$@" >"$WORK/out" 2>"$WORK/err"
	code=$?
	redact <"$WORK/err" >&2
	# restic's status for a wrong password.
	[ "$code" -ne 12 ] || FAIL_STATUS=$FOR_GOOD
	return "$code"
}

# why is the end of the last command's messages.
why() {
	tail -n 5 "$WORK/err"
}

# step is try, ending the run when the command fails.
step() {
	what=$1
	shift
	try "$@" || fail "$what failed (exit $code): $(why)"
}

# api calls the server with the token, which curl reads from its input so
# that it never shows in the list of processes.
api() {
	printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" |
		curl -K - -sS --noproxy '*' "$@"
}

# report tells the server how a run went: kind ok bytes snapshot error.
report() {
	body=$(jq -n --arg kind "$1" --argjson ok "$2" --argjson at "$(date +%s)000" \
		--argjson bytes "$3" --arg snapshot "$4" --arg error "$5" \
		'{kind: $kind, ok: $ok, at: $at, bytes: $bytes, snapshot: $snapshot, error: $error[0:1500]}') || return 1
	api -f -o /dev/null --max-time 30 --retry 5 --retry-delay 10 --retry-all-errors \
		-H 'Content-Type: application/json' --data-binary "$body" \
		"$SERVER/api/v1/admin/backup-status"
}

check_config() {
	[ -n "$REPO" ] || fail_for_good "TESSERA_BACKUP_REPO is not set"
	readable "$PASSWORD_FILE" "password file"
	case $REPO in
	sftp:*)
		readable "$KEY_FILE" "SSH key file"
		readable "$KNOWN_HOSTS" "known_hosts file"
		;;
	esac
}

readable() {
	[ -f "$1" ] && [ -r "$1" ] && [ -s "$1" ] ||
		fail_for_good "the $2 is missing, empty or not readable by user $(id -u) (see the guide)"
}

# open_repository checks that the repository answers, and creates it on the
# first run. One that was there before and is gone is not quietly replaced by
# an empty one.
open_repository() {
	try rs cat config
	case $? in
	0) ;;
	10)
		if [ "$(cat "$STATE/repository" 2>/dev/null)" = "$REPO" ]; then
			fail_for_good "the backup repository that was here before is gone; check the other machine (the guide says how to start a new one)"
		fi
		log "creating the backup repository"
		step "creating the repository" rs init
		;;
	*) fail "cannot open the backup repository (exit $code): $(why)" ;;
	esac
	printf '%s\n' "$REPO" >"$STATE/repository" || fail "cannot write in $STATE"
}

# request_copy has the server copy its database, and sets COPY to the file.
request_copy() {
	status=$(api -o "$WORK/copy.json" -w '%{http_code}' --max-time 3600 \
		--retry 5 --retry-delay 10 --retry-connrefused \
		-X POST "$SERVER/api/v1/admin/backup-copy" 2>"$WORK/err") ||
		fail "cannot reach the server: $(why)"
	case $status in
	200) ;;
	401) fail_for_good "the server refused the backup token; restart both containers after changing it" ;;
	404) fail_for_good "the server has no TESSERA_BACKUP_TOKEN; run docker compose up -d" ;;
	409) fail "the server is busy with another backup or restore" ;;
	*) fail "the server could not copy its database (HTTP $status); see its log" ;;
	esac
	name=$(jq -r '.file // empty' "$WORK/copy.json")
	case $name in
	*/* | '') fail "the server did not name its copy" ;;
	esac
	COPY=$DATA/backup/$name
	[ -r "$COPY" ] || fail "cannot read the server's copy $COPY"
}

do_backup() {
	check_config
	open_repository
	# Removes only locks left by a run that was killed.
	step "removing old locks" rs unlock
	attempt=1
	while :; do
		started=$(date +%s)
		request_copy
		# The copy's folder holds only the newest copy. Backing up the two
		# folders keeps the paths in every snapshot the same.
		set -- "$DATA/backup"
		# There is no blobs folder until the first file is uploaded.
		[ ! -d "$DATA/blobs" ] || set -- "$@" "$DATA/blobs"
		try rs backup --json --host tessera --tag tessera --group-by host,tags \
			--exclude '.upload-*' --exclude '.tessera-backup-*' "$@"
		result=$?
		jq -r 'select(.message_type == "summary") | .snapshot_id // empty' "$WORK/out" >"$WORK/snapshot"
		jq -r 'select(.message_type == "summary") | .total_bytes_processed // empty' "$WORK/out" >"$WORK/bytes"
		[ "$result" -eq 0 ] || fail "the backup failed (exit $result): $(why)"
		is_id "$(cat "$WORK/snapshot")" || fail "restic reported no snapshot id, so the backup cannot be confirmed"
		is_number "$(cat "$WORK/bytes")" || fail "restic reported no size, so the backup cannot be confirmed"
		[ $(($(date +%s) - started)) -gt "$MAX_SECONDS" ] || break
		[ "$attempt" -lt 2 ] ||
			fail "the backup takes longer than the hour the server keeps deleted blobs, so it may be incomplete"
		attempt=2
		log "the backup took long; running it once more, which is much faster"
	done
	log "saved snapshot $(cat "$WORK/snapshot")"
	step "the backup was saved, but removing old ones" rs forget \
		--host tessera --tag tessera --group-by host,tags \
		--keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune
}

is_id() {
	case $1 in
	'' | *[!0-9a-f]*) return 1 ;;
	esac
}

is_number() {
	case $1 in
	'' | *[!0-9]*) return 1 ;;
	esac
}

# do_drill restores the latest backup and checks that a server could start
# from it: the database passes restore's checks and every blob it refers to
# is there.
do_drill() {
	trap 'rm -rf "$DRILL"' EXIT
	check_config
	try rs cat config || fail "cannot open the backup repository (exit $code): $(why)"
	step "removing old locks" rs unlock
	# restic picks the newest; it compares times, not their text.
	if ! try rs snapshots latest --json --host tessera --tag tessera; then
		! grep -q 'no snapshot matched' "$WORK/err" || fail "there is no backup to check yet"
		fail "listing the backups failed (exit $code): $(why)"
	fi
	id=$(jq -r 'last | .id // empty' "$WORK/out")
	is_id "$id" || fail "there is no backup to check yet"
	printf '%s\n' "$id" >"$WORK/snapshot"
	rm -rf "$DRILL"
	mkdir -p "$DRILL/check" || fail "cannot make $DRILL"
	# Without the cache, everything comes from the other machine.
	step "restoring the backup" rs restore "$id" --no-cache --target "$DRILL"
	restored=$DRILL$DATA
	echo $(($(du -sk "$restored" | cut -f1) * 1024)) >"$WORK/bytes"
	db=
	for f in "$restored"/backup/tessera-*.db; do
		[ ! -f "$f" ] || db=$f
	done
	[ -n "$db" ] || fail_for_good "the backup holds no database"
	# The check works on a copy of the database, made in TMPDIR.
	try env TMPDIR="$DRILL/check" \
		tessera-server restore --check-only "$db" --blobs-list "$DRILL/blobs.txt" ||
		fail_for_good "checking the restored database failed (exit $code): $(why)"
	total=0
	missing=0
	first=
	while IFS= read -r blob; do
		total=$((total + 1))
		if [ ! -f "$restored/blobs/$blob" ]; then
			missing=$((missing + 1))
			first=${first:-$blob}
		fi
	done <"$DRILL/blobs.txt"
	[ "$missing" -eq 0 ] ||
		fail_for_good "$missing of $total files the database refers to are missing from the backup, such as blob $first"
	log "snapshot $id restores: the database passes its checks and all $total blobs are there"
}

# run does one backup or drill and reports it, whether or not it worked.
# Only one runs at a time, also across containers sharing the state volume.
run() {
	kind=$1
	WORK=$(mktemp -d) || {
		report "$kind" false 0 "" "cannot make a temporary folder"
		return 1
	}
	log "starting the $kind"
	(
		flock -n 9 || {
			log "waiting for the run in progress"
			flock 9 || fail "cannot lock $STATE"
		}
		"do_$kind"
	) 9>"$STATE/lock"
	result=$?
	ok=true
	error=
	if [ "$result" -ne 0 ]; then
		ok=false
		error=$(cat "$WORK/error" 2>/dev/null)
		error=${error:-the run stopped unexpectedly; see the log of the backup container}
	fi
	snapshot=$(cat "$WORK/snapshot" 2>/dev/null)
	bytes=$(cat "$WORK/bytes" 2>/dev/null)
	rm -rf "$WORK"
	is_id "$snapshot" || snapshot=
	is_number "$bytes" || bytes=0
	if ! report "$kind" "$ok" "$bytes" "$snapshot" "$error"; then
		log "could not report the $kind to the server" >&2
		return 1
	fi
	log "the $kind finished, ok: $ok"
	return "$result"
}

need_token() {
	case $TOKEN in
	'') log "TESSERA_BACKUP_TOKEN is not set" >&2 ;;
	*[!A-Za-z0-9._~+/=-]*) log "TESSERA_BACKUP_TOKEN may hold only letters, digits and ._~+/=-" >&2 ;;
	*) return 0 ;;
	esac
	exit 1
}

# give_up reports a fault that stops every run, then exits.
give_up() {
	log "$*" >&2
	report backup false 0 "" "$*"
	# The restart policy starts the container again; do not do so in a hurry.
	sleep 60
	exit 1
}

# retry_later notes that a scheduled backup or drill is to be run again.
retry_later() {
	echo $(($(date +%s) + RETRY_SECONDS)) >"$STATE/retry-$1" || give_up "cannot write in $STATE"
}

forget_retry() {
	rm -f "$STATE/retry-$1" || give_up "cannot write in $STATE"
}

# attempt is a scheduled run. One that is killed, or fails for a reason that
# may pass, is run once more an hour later.
attempt() {
	# Noted before the run, so that it is there when the run is killed.
	retry_later "$1"
	run "$1"
	case $? in
	0 | "$FOR_GOOD") forget_retry "$1" ;;
	*)
		retry_later "$1"
		log "trying the $1 again later"
		;;
	esac
}

# retry runs what attempt noted, once its time has come.
retry() {
	[ -f "$STATE/retry-$1" ] || return 0
	due=$(cat "$STATE/retry-$1")
	[ "$(date +%s)" -ge "${due:-0}" ] || return 0
	# Removed first: there is one retry, also when it is killed.
	forget_retry "$1"
	run "$1"
}

# schedule sleeps until TESSERA_BACKUP_TIME each day. A night missed because
# the machine was off is made up at the next start. The drill follows the
# first backup of a month.
schedule() {
	case $TIME in
	[01][0-9]:[0-5][0-9] | 2[0-3]:[0-5][0-9]) ;;
	*) give_up "TESSERA_BACKUP_TIME must be a time such as 03:30" ;;
	esac
	at=$(printf '%s' "$TIME" | tr -d :)
	if [ ! -s "$STATE/last-night" ]; then
		# A first start after today's time waits for tomorrow's.
		night=none
		[ "$(date +%H%M)" -lt "$at" ] || night=$(date +%Y-%m-%d)
		echo "$night" >"$STATE/last-night" || give_up "cannot write in $STATE"
	fi
	[ -s "$STATE/drill-month" ] || date +%Y-%m >"$STATE/drill-month" || give_up "cannot write in $STATE"
	trap 'exit 0' TERM INT
	log "backing up every day at $TIME $(date +%Z)"
	while :; do
		today=$(date +%Y-%m-%d)
		if [ "$(date +%H%M)" -ge "$at" ] && [ "$(cat "$STATE/last-night")" != "$today" ]; then
			# Noted first, so a run that is killed is not repeated in a loop.
			echo "$today" >"$STATE/last-night" || give_up "cannot write in $STATE"
			attempt backup
			month=$(date +%Y-%m)
			if [ "$(cat "$STATE/drill-month")" != "$month" ]; then
				echo "$month" >"$STATE/drill-month" || give_up "cannot write in $STATE"
				attempt drill
			fi
		fi
		retry backup
		retry drill
		sleep 30 &
		wait $!
	done
}

case ${1:-} in
'')
	need_token
	schedule
	;;
--now)
	need_token
	run backup
	;;
--drill-now)
	need_token
	run drill
	;;
restic)
	shift
	# The same lock as a run's: a run removes old locks in the repository,
	# and must not meet this command's.
	(
		flock -n 9 || {
			log "waiting for the run in progress" >&2
			flock 9 || exit 1
		}
		rs "$@"
	) 9>"$STATE/lock"
	;;
*)
	echo "usage: run.sh [--now | --drill-now | restic ...]" >&2
	exit 2
	;;
esac
