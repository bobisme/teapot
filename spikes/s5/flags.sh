# Sourced: Chromium flag sets tried in spike 5 (besides the base set that
# chrome-inside.sh always passes: --headless=new --disable-gpu,
# --user-data-dir, --proxy-server, --ignore-certificate-errors-spki-list).

# Every candidate from the bone, plus the WebRTC policy.
FULL=(
  "--proxy-bypass-list=<-loopback>"
  --disable-background-networking
  --disable-component-update
  --disable-sync
  --no-first-run
  --no-default-browser-check
  --disable-default-apps
  --disable-domain-reliability
  --disable-client-side-phishing-detection
  --metrics-recording-only
  --disable-features=DnsOverHttps,OptimizationHints,MediaRouter,Translate,WebRtcHideLocalIpsWithMdns
  "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"
  --disable-quic
  --force-webrtc-ip-handling-policy=disable_non_proxied_udp
  --webrtc-ip-handling-policy=disable_non_proxied_udp
)

# What the WebRTC test showed to be needed for zero drops (see RESULTS.md).
MIN=(
  --webrtc-ip-handling-policy=disable_non_proxied_udp
  --disable-features=WebRtcHideLocalIpsWithMdns
)

# Tried against the background requests that still reach the proxy.
EXTRA=(
  --no-service-autorun
  --password-store=basic
  --use-mock-keychain
  --disable-field-trial-config
  --disable-search-engine-choice-screen
  --disable-features=PushMessaging,GCMChannelStatusRequest,AccountConsistency,ChromeSignin,BoundSessionCredentials,OptimizationGuideModelDownloading,AutofillServerCommunication,InterestFeedContentSuggestions,CertificateTransparencyComponentUpdater
)
