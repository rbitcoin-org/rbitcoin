# Sourced by the publish scripts.
# shellcheck shell=bash

# Give every later `git` call the token for github.com. It goes in through the
# environment, so no argument, remote URL, or config file holds it. The empty
# value first drops a header that actions/checkout left in the repository
# config: GitHub refuses a request with two.
github_git_auth() {
  export GIT_CONFIG_COUNT=2
  export GIT_CONFIG_KEY_0="http.https://github.com/.extraheader"
  export GIT_CONFIG_VALUE_0=""
  export GIT_CONFIG_KEY_1="$GIT_CONFIG_KEY_0"
  GIT_CONFIG_VALUE_1="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$1" | base64 | tr -d '\n')"
  export GIT_CONFIG_VALUE_1
}
