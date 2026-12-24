// The version of this build, shown in Settings and compared with the newest release on GitHub (only the numbers
// before a space count there).
#pragma once

namespace sx
{

constexpr const char *kAppVersion = "1.2.1 + Usenet";
constexpr const char *kTitleId = "PPSA77711";
constexpr const char *kUpdateRepo = "arvkmr/unofficial-stremio-ps5-port";
// Only for trying the update before a newer release exists: offers the newest published release even when it is
// not newer than this build. Keep it false in a release.
constexpr bool kUpdateOfferAnyVersion = false;

} // namespace sx
