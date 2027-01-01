#!/bin/sh
# Nginx Proxy Guard Nginx Docker Entrypoint
# Handles volume initialization, GeoIP updates, raw log configuration, and nginx startup

set -e

echo "=========================================="
echo "  Nginx Proxy Guard Nginx Proxy"
echo "=========================================="

NGINX_DEFAULT="/etc/nginx.default"
NGINX_DIR="/etc/nginx"
GEOIP_DIR="/etc/nginx/geoip"
LOG_DIR="/etc/nginx/logs"
LEGACY_LOG_DIR="/var/log/nginx"
RAW_LOG_CONFIG="/etc/nginx/conf.d/.raw_log_config"
# The API installs the same path on every rotation it runs (nginx/logrotate.go).
# Images before the path was unified wrote nginx-proxy-guard instead; that stale
# copy (old `size`/`rotate` rules) is removed below.
LOGROTATE_CONFIG="/etc/logrotate.d/nginx-guard"
STALE_LOGROTATE_CONFIG="/etc/logrotate.d/nginx-proxy-guard"

# =============================================================================
# Volume Initialization
# When /etc/nginx is mounted as a volume, it may be empty
# Copy default configuration files from /etc/nginx.default
# =============================================================================
initialize_nginx_volume() {
    if [ ! -f "$NGINX_DIR/nginx.conf" ]; then
        echo "[Entrypoint] Initializing nginx volume from defaults..."

        # Copy all default files to the volume
        cp -a "$NGINX_DEFAULT/." "$NGINX_DIR/"

        # Create required subdirectories that might be missing
        mkdir -p "$NGINX_DIR/conf.d"
        mkdir -p "$NGINX_DIR/stream.d"
        mkdir -p "$NGINX_DIR/certs"
        mkdir -p "$NGINX_DIR/geoip"
        mkdir -p "$NGINX_DIR/modsec"
        mkdir -p "$NGINX_DIR/includes"
        mkdir -p "$NGINX_DIR/acme-challenge"
        mkdir -p "$NGINX_DIR/owasp-crs"
        mkdir -p "$NGINX_DIR/logs"

        # Set permissions
        chown -R nginx:nginx "$NGINX_DIR/conf.d" "$NGINX_DIR/stream.d" "$NGINX_DIR/certs" "$NGINX_DIR/geoip" "$NGINX_DIR/modsec" "$NGINX_DIR/logs" 2>/dev/null || true

        echo "[Entrypoint] Nginx volume initialized successfully"
    else
        echo "[Entrypoint] Nginx configuration found in volume"
    fi
}

# Function to ensure GeoIP config files exist in geoip volume
ensure_geoip_configs() {
    # Create geoip-enabled.conf if it doesn't exist (volume may be empty)
    if [ ! -f "$GEOIP_DIR/geoip-enabled.conf" ]; then
        echo "[Entrypoint] Creating geoip-enabled.conf..."
        cat > "$GEOIP_DIR/geoip-enabled.conf" << 'GEOIPCONF'
# ==========================================================================
# GeoIP2 Configuration for Nginx Proxy Guard
# Provides country and ASN information for access control and logging
# ==========================================================================

# GeoIP2 Country Database
geoip2 /etc/nginx/geoip/GeoLite2-Country.mmdb {
    auto_reload 60m;
    $geoip2_metadata_country_build metadata build_epoch;
    $geoip2_country_code default=-- source=$remote_addr country iso_code;
    $geoip2_country_name default="Unknown" source=$remote_addr country names en;
    $geoip2_continent_code default=-- source=$remote_addr continent code;
}

# GeoIP2 ASN Database (for ISP/Organization info)
geoip2 /etc/nginx/geoip/GeoLite2-ASN.mmdb {
    auto_reload 60m;
    $geoip2_asn default=0 source=$remote_addr autonomous_system_number;
    $geoip2_org default="Unknown" source=$remote_addr autonomous_system_organization;
}
GEOIPCONF
    fi

    # Create geoip-disabled.conf if it doesn't exist
    if [ ! -f "$GEOIP_DIR/geoip-disabled.conf" ]; then
        echo "[Entrypoint] Creating geoip-disabled.conf..."
        cat > "$GEOIP_DIR/geoip-disabled.conf" << 'GEODISABLED'
# ==========================================================================
# GeoIP2 Disabled - Placeholder Variables
# ==========================================================================
# This file provides default values when GeoIP databases are not available

map $remote_addr $geoip2_country_code {
    default "--";
}

map $remote_addr $geoip2_country_name {
    default "Unknown";
}

map $remote_addr $geoip2_continent_code {
    default "--";
}

map $remote_addr $geoip2_asn {
    default "0";
}

map $remote_addr $geoip2_org {
    default "Unknown";
}
GEODISABLED
    fi
}

# Function to setup GeoIP configuration
setup_geoip_config() {
    local geoip_enabled=false

    # First ensure config files exist in volume
    ensure_geoip_configs

    # Check if valid GeoIP databases exist
    if [ -f "$GEOIP_DIR/GeoLite2-Country.mmdb" ] && [ -f "$GEOIP_DIR/GeoLite2-ASN.mmdb" ]; then
        # E2E test override: bypass size check for small synthetic fixtures
        # (MaxMind test mmdbs are ~18KB; production GeoLite2 is ~3MB+)
        if [ "${NGINX_GEOIP_SKIP_SIZE_CHECK:-}" = "true" ]; then
            geoip_enabled=true
        else
            # Additional check: file size should be reasonable (> 1MB for Country DB)
            local country_size
            country_size=$(stat -c%s "$GEOIP_DIR/GeoLite2-Country.mmdb" 2>/dev/null || echo "0")
            local asn_size
            asn_size=$(stat -c%s "$GEOIP_DIR/GeoLite2-ASN.mmdb" 2>/dev/null || echo "0")
            # Valid GeoIP databases are at least 1MB
            if [ "$country_size" -gt 1000000 ] && [ "$asn_size" -gt 1000000 ]; then
                geoip_enabled=true
            fi
        fi
    fi

    # Create symlink to appropriate config (always recreate to handle volume mount)
    rm -f "$GEOIP_DIR/geoip-active.conf"

    if [ "$geoip_enabled" = true ]; then
        echo "[Entrypoint] GeoIP databases found - enabling GeoIP features"
        ln -sf "$GEOIP_DIR/geoip-enabled.conf" "$GEOIP_DIR/geoip-active.conf"
        rm -f "$GEOIP_DIR/.no-geoip"
    else
        echo "[Entrypoint] GeoIP databases not available - using placeholder values"
        ln -sf "$GEOIP_DIR/geoip-disabled.conf" "$GEOIP_DIR/geoip-active.conf"
        touch "$GEOIP_DIR/.no-geoip"
    fi
}

# Function to setup log file configuration
# IMPORTANT: We always keep stdout/stderr for LogCollector (docker logs)
# Raw log files are ADDITIONAL storage, not a replacement
# Raw logs are stored in /etc/nginx/logs (within the consolidated volume) for API access
setup_log_files() {
    # Raw logging is the log collector's source and has been mandatory since
    # v2.17.1; the API writes .raw_log_config every time it applies the
    # settings. A missing file means "not written yet" (a fresh volume, or the
    # first start after an upgrade, when nginx comes up before the new API),
    # not "off": treating it as off dropped access logs until the API applied
    # the settings again.
    local raw_log_enabled=true

    if [ -f "$RAW_LOG_CONFIG" ]; then
        raw_log_enabled=$(grep "^ENABLED=" "$RAW_LOG_CONFIG" | cut -d'=' -f2)
    fi

    echo "[Entrypoint] Raw log enabled: $raw_log_enabled"

    rm -f "$STALE_LOGROTATE_CONFIG" 2>/dev/null || true

    # Create log directory within consolidated volume
    mkdir -p "$LOG_DIR"
    chown nginx:nginx "$LOG_DIR"

    # Always set up stdout/stderr for Docker logging (LogCollector needs this)
    # These go to the legacy location for nginx's default config
    rm -f "$LEGACY_LOG_DIR/access.log" "$LEGACY_LOG_DIR/error.log" 2>/dev/null || true
    ln -sf /dev/stdout "$LEGACY_LOG_DIR/access.log"
    ln -sf /dev/stderr "$LEGACY_LOG_DIR/error.log"
    echo "[Entrypoint] Docker log forwarding configured (stdout/stderr)"

    if [ "$raw_log_enabled" = "true" ]; then
        # Create ADDITIONAL log files for raw storage in consolidated volume
        echo "[Entrypoint] Setting up additional raw log files in $LOG_DIR..."
        touch "$LOG_DIR/access_raw.log" "$LOG_DIR/error_raw.log" "$LOG_DIR/stream_raw.log"
        chown nginx:nginx "$LOG_DIR/access_raw.log" "$LOG_DIR/error_raw.log" "$LOG_DIR/stream_raw.log"
        chmod 644 "$LOG_DIR/access_raw.log" "$LOG_DIR/error_raw.log" "$LOG_DIR/stream_raw.log"

        # Migrate old logs from legacy location if they exist
        if [ -f "$LEGACY_LOG_DIR/access_raw.log" ] && [ ! -L "$LEGACY_LOG_DIR/access_raw.log" ]; then
            echo "[Entrypoint] Migrating existing raw logs to consolidated volume..."
            mv "$LEGACY_LOG_DIR/access_raw.log"* "$LOG_DIR/" 2>/dev/null || true
            mv "$LEGACY_LOG_DIR/error_raw.log"* "$LOG_DIR/" 2>/dev/null || true
        fi

        # Create nginx config to enable dual logging (using consolidated volume path)
        cat > /etc/nginx/conf.d/00-raw-logging.conf << 'RAWLOG'
# Raw log file storage (in addition to stdout/stderr)
# Auto-generated by entrypoint - do not edit manually
# Logs stored in /etc/nginx/logs for API access via consolidated volume

# Additional access log to file (main format)
access_log /etc/nginx/logs/access_raw.log main;

# Note: error_log can only have one destination in nginx main context
# For error logs, we log to both via Dockerfile symlink trick is not possible
# Error logs are captured from stderr which goes to error.log -> /dev/stderr
RAWLOG
        echo "[Entrypoint] Dual logging nginx config created"

        # Setup logrotate for raw log files
        if [ -f "/etc/nginx/conf.d/.logrotate.conf" ]; then
            cp /etc/nginx/conf.d/.logrotate.conf "$LOGROTATE_CONFIG"
            # Update paths in logrotate config
            sed -i "s|/var/log/nginx|$LOG_DIR|g" "$LOGROTATE_CONFIG"
            echo "[Entrypoint] Logrotate configuration installed from volume"
        else
            # Default until the API writes its own (same rules as
            # api/internal/nginx/logrotate_config.go with the defaults: 100 MB,
            # 7 days). maxage is the retention; rotate is only a safety cap.
            cat > "$LOGROTATE_CONFIG" << LOGROTATE
$LOG_DIR/access_raw.log $LOG_DIR/error_raw.log {
    daily
    maxsize 100M
    maxage 7
    rotate 336
    missingok
    notifempty
    create 0644 nginx nginx
    sharedscripts
    dateext
    dateformat -%Y%m%d-%H%M%S
    compress
    delaycompress
    postrotate
        [ -f /var/run/nginx.pid ] && kill -USR1 \$(cat /var/run/nginx.pid) 2>/dev/null || true
    endscript
}
LOGROTATE
            echo "[Entrypoint] Default logrotate configuration created"
        fi

        # Run logrotate once to ensure state is initialized
        logrotate -s /var/lib/logrotate.status "$LOGROTATE_CONFIG" 2>/dev/null || true
    else
        # Remove raw logging config if exists
        rm -f /etc/nginx/conf.d/00-raw-logging.conf 2>/dev/null || true
        rm -f "$LOGROTATE_CONFIG" 2>/dev/null || true
        echo "[Entrypoint] Raw logging disabled, using stdout/stderr only"
    fi
}

# Initialize nginx volume if empty (when mounted as consolidated volume)
initialize_nginx_volume
mkdir -p "$NGINX_DIR/stream.d"
chown nginx:nginx "$NGINX_DIR/stream.d" 2>/dev/null || true

# Always update static HTML files from default (for new features like font support)
update_static_html() {
    echo "[Entrypoint] Updating static HTML files from defaults..."
    if [ -d "$NGINX_DEFAULT/html" ]; then
        cp -f "$NGINX_DEFAULT/html/"*.html "$NGINX_DIR/html/" 2>/dev/null || true
        cp -f "$NGINX_DEFAULT/html/"*.ico "$NGINX_DIR/html/" 2>/dev/null || true
        chmod 644 "$NGINX_DIR/html/"*.html 2>/dev/null || true
        echo "[Entrypoint] Static HTML files updated"
    fi
}
update_static_html

# Main nginx.conf is owned by the API — it is regenerated from the
# global_settings table on every startup and on every Global Settings save
# (issue #121). The image ships a conservative baseline so nginx can come up
# on the very first boot (before the API has ever run); on subsequent boots
# the API-generated file already exists and must be preserved so operator
# customisations stick.
ensure_main_nginx_conf() {
    local default_conf="$NGINX_DEFAULT/nginx.conf"
    local current_conf="$NGINX_DIR/nginx.conf"
    if [ ! -f "$default_conf" ]; then
        return
    fi
    if [ ! -f "$current_conf" ]; then
        echo "[Entrypoint] Seeding nginx.conf from image default (first boot)"
        cp -f "$default_conf" "$current_conf"
        chmod 644 "$current_conf"
    fi
}
ensure_main_nginx_conf

# Always update ModSecurity configs from defaults (for security fixes and CRS global loading)
update_modsec_configs() {
    if [ -f "$NGINX_DEFAULT/modsec/modsec-base.conf" ]; then
        echo "[Entrypoint] Updating ModSecurity base config from defaults..."
        cp -f "$NGINX_DEFAULT/modsec/modsec-base.conf" "$NGINX_DIR/modsec/modsec-base.conf" 2>/dev/null || true
        chown nginx:nginx "$NGINX_DIR/modsec/modsec-base.conf" 2>/dev/null || true
        chmod 644 "$NGINX_DIR/modsec/modsec-base.conf" 2>/dev/null || true
        echo "[Entrypoint] ModSecurity base config updated"
    fi
    if [ -f "$NGINX_DEFAULT/modsec/crs-global.conf" ]; then
        echo "[Entrypoint] Updating CRS global config from defaults..."
        cp -f "$NGINX_DEFAULT/modsec/crs-global.conf" "$NGINX_DIR/modsec/crs-global.conf" 2>/dev/null || true
        chown nginx:nginx "$NGINX_DIR/modsec/crs-global.conf" 2>/dev/null || true
        chmod 644 "$NGINX_DIR/modsec/crs-global.conf" 2>/dev/null || true
        echo "[Entrypoint] CRS global config updated"
    fi
}
update_modsec_configs

# NPG's own rules in modsec/custom-rules.conf (health check, Socket.IO,
# WebSocket). Unlike the two files above, this one is also the operator's, so it
# is never overwritten: only NPG's rules in it that were never edited are
# upgraded, everything else is kept byte for byte (see the script).
upgrade_custom_rules() {
    sh /scripts/upgrade-custom-rules.sh "$NGINX_DIR/modsec/custom-rules.conf" \
        "$NGINX_DEFAULT/modsec/custom-rules.conf" /scripts/custom-rules.conf.v2.60.0 \
        || echo "[Entrypoint] WARN: could not upgrade NPG's rules in modsec/custom-rules.conf; compare it with $NGINX_DEFAULT/modsec/custom-rules.conf"
}
upgrade_custom_rules

# Always update app-managed nginx includes from defaults.
# These files (block_exploits.conf, proxy_params.conf) are shipped by NPG,
# their rule IDs (FILE-001, VCS-001, ENV-001, ...) are referenced from the
# application, and they must pick up security-rule updates on upgrade. User
# customisation belongs in the Global Nginx Conf / per-host Advanced Config,
# not in these files.
update_managed_includes() {
    if [ ! -d "$NGINX_DEFAULT/includes" ]; then
        return
    fi
    echo "[Entrypoint] Updating nginx includes from defaults..."
    cp -f "$NGINX_DEFAULT/includes/"*.conf "$NGINX_DIR/includes/" 2>/dev/null || true
    chown nginx:nginx "$NGINX_DIR/includes/"*.conf 2>/dev/null || true
    chmod 644 "$NGINX_DIR/includes/"*.conf 2>/dev/null || true
    echo "[Entrypoint] Nginx includes updated"
}
update_managed_includes

# conf.d/forwarded-port.conf defines $npg_forwarded_port, which the
# proxy_params.conf installed above uses. conf.d is copied only into a new
# volume, so an install from an older image lacks the file, and nginx refuses
# to start with an unknown variable: install it on every start as well. If it
# cannot be installed, keep sending the listen port rather than fail to start.
update_forwarded_port_map() {
    src="$NGINX_DEFAULT/conf.d/forwarded-port.conf"
    dst="$NGINX_DIR/conf.d/forwarded-port.conf"
    [ -f "$src" ] || return 0
    cp -f "$src" "$dst" 2>/dev/null || true
    chown nginx:nginx "$dst" 2>/dev/null || true
    chmod 644 "$dst" 2>/dev/null || true
    if ! cmp -s "$src" "$dst"; then
        echo "[Entrypoint] WARN: could not install conf.d/forwarded-port.conf; X-Forwarded-Port stays the port nginx listens on"
        sed -i 's/\$npg_forwarded_port/$server_port/' "$NGINX_DIR/includes/proxy_params.conf" 2>/dev/null || true
    fi
}
update_forwarded_port_map

# Refresh the vendored OWASP CRS ruleset when the image ships a different
# version than the volume copy. The volume masks /etc/nginx/owasp-crs, so
# without this the WAF rules stay frozen at whatever CRS version the install
# was first provisioned with (crs-global.conf — refreshed above — includes
# the volume's rules/*.conf). The ruleset is vendor-owned: custom rules live
# in modsec/custom-rules.conf and per-host modsec/host_*.conf, never here.
# Exception: crs-setup.conf may be operator-tuned, so it is preserved when it
# differs from the (old) vendor example shipped alongside it.
update_owasp_crs() {
    local default_crs="$NGINX_DEFAULT/owasp-crs"
    local current_crs="$NGINX_DIR/owasp-crs"
    local stamp=".npg-crs-version"

    if [ ! -d "$default_crs" ]; then
        return 0
    fi

    local image_version=""
    [ -f "$default_crs/$stamp" ] && image_version=$(cat "$default_crs/$stamp")
    if [ -z "$image_version" ]; then
        # Image predates version stamping — keep the old behaviour.
        return 0
    fi

    local volume_version=""
    [ -f "$current_crs/$stamp" ] && volume_version=$(cat "$current_crs/$stamp")
    if [ "$volume_version" = "$image_version" ]; then
        echo "[Entrypoint] OWASP CRS up to date ($image_version)"
        return 0
    fi

    echo "[Entrypoint] OWASP CRS in volume (${volume_version:-pre-stamp version}) differs from image ($image_version) - refreshing ruleset..."

    # Preserve operator-tunable files across the refresh. In the CRS layout the
    # vendor rules are plain rules/*.conf (vendor-owned, safe to replace), but a
    # handful of files are shipped as *.conf.example and meant to be activated /
    # edited by the operator: crs-setup.conf and the exclusion files
    # (REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf, RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf).
    # For every *.conf.example in the CURRENT volume, if the activated *.conf
    # exists and differs from its example, it is operator-modified — stash and
    # restore it so a version refresh (incl. the first stamped-image boot, when
    # volume_version is empty) cannot silently wipe WAF tuning.
    local stash="/tmp/.npg-crs-preserved"
    rm -rf "$stash"; mkdir -p "$stash"
    local preserved_any=""
    local example active rel
    for example in $(find "$current_crs" -name '*.conf.example' 2>/dev/null); do
        active="${example%.example}"
        [ -f "$active" ] || continue
        if cmp -s "$active" "$example"; then
            continue # untouched vendor default — take the new version's default
        fi
        rel="${active#$current_crs/}"
        mkdir -p "$stash/$(dirname "$rel")"
        cp -f "$active" "$stash/$rel"
        preserved_any="$preserved_any $rel"
    done

    # Stage the new ruleset next to the old one (same volume), then swap.
    # If the container dies mid-swap the stamp check re-runs the refresh on
    # the next boot, so this is self-healing.
    rm -rf "$current_crs.new"
    cp -a "$default_crs" "$current_crs.new"
    rm -rf "$current_crs"
    mv "$current_crs.new" "$current_crs"

    if [ -n "$preserved_any" ]; then
        for rel in $preserved_any; do
            mkdir -p "$current_crs/$(dirname "$rel")"
            cp -f "$stash/$rel" "$current_crs/$rel"
        done
        echo "[Entrypoint] Preserved operator-modified CRS file(s):$preserved_any (new vendor defaults available at the matching *.conf.example)"
    fi
    rm -rf "$stash"

    chown -R nginx:nginx "$current_crs" 2>/dev/null || true
    echo "[Entrypoint] OWASP CRS refreshed to $image_version"
}
update_owasp_crs

# Prune non-runtime CRS files from the volume on every boot (idempotent). The CRS
# regression tests carry sample attack payloads (webshells etc.) that antivirus flags
# on the host disk (Windows Defender: Backdoor:PHP/Chopper — #182). Only crs-setup.conf
# + rules/*.conf are loaded, so this is safe; doing it unconditionally (not just on a
# version-change refresh) also cleans EXISTING volumes that predate the image-side strip.
prune_owasp_crs_nonruntime() {
    local crs="$NGINX_DIR/owasp-crs"
    [ -d "$crs" ] || return 0
    if [ -d "$crs/tests" ] || [ -d "$crs/util" ] || [ -d "$crs/docs" ] || [ -d "$crs/.github" ]; then
        rm -rf "$crs/tests" "$crs/util" "$crs/docs" "$crs/.github" 2>/dev/null || true
        echo "[Entrypoint] Pruned non-runtime OWASP CRS files (tests/util/docs) from the volume (#182)"
    fi
}
prune_owasp_crs_nonruntime

# Run GeoIP update if script exists and license key is provided
if [ -x /scripts/geoip-update.sh ]; then
    echo "[Entrypoint] Running GeoIP database update..."
    /scripts/geoip-update.sh || echo "[Entrypoint] GeoIP update failed, continuing without GeoIP"
fi

# Setup GeoIP configuration based on available databases
setup_geoip_config

# Setup log files based on raw log configuration
setup_log_files

# Create required directories
mkdir -p /var/cache/nginx/proxy
mkdir -p /tmp/modsecurity/tmp
mkdir -p /tmp/modsecurity/data
mkdir -p /tmp/modsecurity/upload
mkdir -p /var/www/acme-challenge

# Self-signed default certificate for the loopback HTTPS server (#209). The
# Cloudflare Tunnel connector reaches nginx over https://localhost, whose SNI
# ("localhost") matches no proxy host — so without a certificate here the
# default server's `ssl_reject_handshake on` aborts the handshake ("remote
# error: tls: unrecognized name"). This cert lets the loopback handshake
# complete; real hosts are then routed by the Host header. Loopback-only and
# self-signed (the tunnel uses "No TLS Verify"); generated once, then reused.
mkdir -p /etc/nginx/certs
DEFAULT_CERT="/etc/nginx/certs/default-selfsigned.crt"
DEFAULT_KEY="/etc/nginx/certs/default-selfsigned.key"
if [ ! -s "$DEFAULT_CERT" ] || [ ! -s "$DEFAULT_KEY" ]; then
    echo "[Entrypoint] Generating self-signed default certificate (loopback HTTPS / Cloudflare Tunnel)..."
    openssl req -x509 -nodes -days 36500 -newkey rsa:2048 \
        -keyout "$DEFAULT_KEY" -out "$DEFAULT_CERT" \
        -subj "/CN=localhost" 2>/dev/null || echo "[Entrypoint] WARN: could not generate default certificate"
    chown nginx:nginx "$DEFAULT_CERT" "$DEFAULT_KEY" 2>/dev/null || true
    chmod 600 "$DEFAULT_KEY" 2>/dev/null || true
fi

# Clean up stale temp files from previous runs (orphaned by crashes/interrupted transfers)
echo "[Entrypoint] Cleaning up stale temp files..."
find /etc/nginx/client_body_temp /etc/nginx/proxy_temp /etc/nginx/fastcgi_temp \
     /etc/nginx/uwsgi_temp /etc/nginx/scgi_temp \
     /tmp/modsecurity/tmp /tmp/modsecurity/upload \
     -type f -mmin +60 -delete 2>/dev/null || true

# Set permissions
chown -R nginx:nginx /var/cache/nginx /tmp/modsecurity /var/www/acme-challenge 2>/dev/null || true

# Background periodic cleanup of stale temp files (every hour)
(while true; do
    sleep 3600
    find /etc/nginx/client_body_temp /etc/nginx/proxy_temp /etc/nginx/fastcgi_temp \
         /etc/nginx/uwsgi_temp /etc/nginx/scgi_temp \
         /tmp/modsecurity/tmp /tmp/modsecurity/upload \
         -type f -mmin +60 -delete 2>/dev/null || true
done) &

# Test nginx configuration with auto-recovery
# If nginx -t fails, identify and disable the problematic config file,
# then retry. This prevents one broken host from taking down all hosts.
test_and_recover_nginx() {
    local max_retries=20
    local retry=0
    local disabled_count=0

    while [ $retry -lt $max_retries ]; do
        local test_output
        test_output=$(nginx -t 2>&1)

        if [ $? -eq 0 ]; then
            if [ $disabled_count -gt 0 ]; then
                echo "[Entrypoint] WARNING: Nginx started with $disabled_count config(s) disabled."
                echo "[Entrypoint] Disabled configs will be regenerated when the API syncs on startup."
                ls /etc/nginx/conf.d/*.disabled 2>/dev/null | while read f; do
                    echo "[Entrypoint]   - $(basename "$f")"
                done
            fi
            return 0
        fi

        # Try to identify the problematic config file
        local problem_conf=""

        # Method 1: Config file referenced directly in error
        # e.g. "in /etc/nginx/conf.d/proxy_host_foo.conf:10"
        problem_conf=$(echo "$test_output" | sed -n 's|.*in /etc/nginx/conf\.d/\([^:]*\.conf\).*|\1|p' | head -1)

        # Method 2: Extract missing resource path, find which config references it
        if [ -z "$problem_conf" ]; then
            local problem_path=""
            # Missing SSL certificate
            problem_path=$(echo "$test_output" | sed -n 's|.*cannot load certificate "\([^"]*\)".*|\1|p' | head -1)
            # Missing SSL key
            [ -z "$problem_path" ] && problem_path=$(echo "$test_output" | sed -n 's|.*cannot load certificate key "\([^"]*\)".*|\1|p' | head -1)
            # Missing file (open() failed)
            [ -z "$problem_path" ] && problem_path=$(echo "$test_output" | sed -n 's|.*open() "\([^"]*\)" failed.*|\1|p' | head -1)

            if [ -n "$problem_path" ]; then
                local found_file
                found_file=$(grep -l "$problem_path" /etc/nginx/conf.d/*.conf 2>/dev/null | head -1)
                [ -n "$found_file" ] && problem_conf=$(basename "$found_file")
            fi
        fi

        # Safety: only auto-disable host configs, not system configs
        case "$problem_conf" in
            proxy_host_*|redirect_host_*)
                echo "[Entrypoint] Disabling broken config: $problem_conf"
                mv "/etc/nginx/conf.d/$problem_conf" "/etc/nginx/conf.d/$problem_conf.disabled"
                disabled_count=$((disabled_count + 1))
                retry=$((retry + 1))
                ;;
            *)
                echo "[Entrypoint] Nginx config test failed (non-host config issue):"
                echo "$test_output"
                return 1
                ;;
        esac
    done

    echo "[Entrypoint] Too many broken configs ($max_retries), aborting."
    return 1
}

echo "[Entrypoint] Testing nginx configuration..."
if test_and_recover_nginx; then
    echo "[Entrypoint] Nginx configuration OK"
else
    echo "[Entrypoint] Nginx configuration test failed!"
    exit 1
fi

# --- Cloudflare Tunnel connector supervisor (Phase 1, token mode) ---------------
# The api writes/removes /etc/nginx/cloudflared/token (shared nginx_data volume).
# This loop converges the connector process to the file's state:
#   file appears / mtime changes -> (re)start cloudflared with that token
#   file removed                 -> stop cloudflared
#   process crashes              -> restart with exponential backoff (5s..60s)
# Token value is NEVER echoed. Logs are prefixed [cloudflared].
CLOUDFLARED_TOKEN_FILE=/etc/nginx/cloudflared/token
# Metrics port must match the api's CloudflaredReady probe (same env there).
# Configurable so two host-network NPG instances on one box don't collide.
CLOUDFLARED_METRICS_PORT="${CLOUDFLARED_METRICS_PORT:-20241}"

start_cloudflared() {
    cloudflared --no-autoupdate --metrics "127.0.0.1:${CLOUDFLARED_METRICS_PORT}" \
        tunnel run --token-file "$CLOUDFLARED_TOKEN_FILE" 2>&1 \
        | while IFS= read -r line; do echo "[cloudflared] $line"; done &
}

# NOTE: the three supervisor echo messages below ("token file changed",
# "connector not running", "token removed") are matched verbatim by
# test/e2e/specs/settings/cloudflare-tunnel.spec.ts (SUPERVISOR_PHRASES) to
# tell supervisor lines apart from connector binary output — rewording any of
# them requires updating that spec.
cloudflared_supervisor() {
    last_mtime=""
    backoff=5
    while true; do
        if [ -f "$CLOUDFLARED_TOKEN_FILE" ]; then
            mtime=$(stat -c %Y "$CLOUDFLARED_TOKEN_FILE" 2>/dev/null || echo 0)
            if [ "$mtime" != "$last_mtime" ]; then
                echo "[cloudflared] token file changed; (re)starting connector"
                # `|| true`: entrypoint runs under `set -e`, inherited by this
                # backgrounded subshell — a no-match pkill (exit 1) would kill
                # the whole supervisor loop.
                pkill -x cloudflared 2>/dev/null || true
                sleep 1
                start_cloudflared
                last_mtime="$mtime"
                backoff=5
            elif ! pgrep -x cloudflared >/dev/null 2>&1; then
                echo "[cloudflared] connector not running; restarting in ${backoff}s"
                # Sleep in <=5s slices, re-checking the token file each slice:
                # if it changed or disappeared mid-backoff, stop waiting so the
                # outer loop reacts promptly (restart with new token / stop)
                # instead of staying blind for the full backoff.
                interrupted=0
                slept=0
                while [ "$slept" -lt "$backoff" ]; do
                    slice=$((backoff - slept))
                    if [ "$slice" -gt 5 ]; then slice=5; fi
                    sleep "$slice"
                    slept=$((slept + slice))
                    cur_mtime=$(stat -c %Y "$CLOUDFLARED_TOKEN_FILE" 2>/dev/null || echo "")
                    if [ "$cur_mtime" != "$last_mtime" ]; then
                        interrupted=1
                        break
                    fi
                done
                backoff=$((backoff * 2))
                if [ "$backoff" -gt 60 ]; then backoff=60; fi
                if [ "$interrupted" -eq 0 ]; then
                    start_cloudflared
                fi
            else
                backoff=5
            fi
        else
            if pgrep -x cloudflared >/dev/null 2>&1; then
                echo "[cloudflared] token removed; stopping connector"
                pkill -x cloudflared 2>/dev/null || true
            fi
            last_mtime=""
        fi
        sleep 5
    done
}

cloudflared_supervisor &

echo "[Entrypoint] Starting nginx..."
exec nginx -g "daemon off;"
