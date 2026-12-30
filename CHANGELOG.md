# Changelog

Versions follow [Semantic Versioning](https://semver.org). For 1.1.0 and earlier, see the tags and commits.

## Unreleased (planned as 1.2.0)

### Added

- Rate limits on `login` (60 requests a minute), `sso.callback` (30) and `logout` (20), for each user, or each IP address when
  signed out. They can be changed with `rate_limits` in the app's `config/magepulse-sso.php`.

### Changed

- Back-channel logout and usage keep their limits of 60 and 300 a minute, and these can now be changed too. Their middleware is now
  `throttle:sso-backchannel-logout` and `throttle:sso-usage`, so an app's test that checks for `throttle:60,1` needs updating.
