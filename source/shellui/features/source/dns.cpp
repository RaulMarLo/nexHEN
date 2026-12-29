/*
Copyright (C) 2026 ItsJokerZz

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation; either version 3, or (at your option) any
later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; see the file COPYING. If not, see
<http://www.gnu.org/licenses/>.
*/

#include "errors.h"
#include "log.h"
#include "system.h"
#include "system_includes.h"

#include "defs.h"
#include "funcs.h"
#include "helpers.h"
#include "shellui_hooks.h"
#include "utilities.h"

#ifdef __PROSPERO__

namespace {
constexpr int kDnsAutomatic = 0;
constexpr int kDnsManual = 1;

struct DnsProfile {
  const char *name;
  int flag_key;
  int address_key;
};

constexpr DnsProfile kProfiles[] = {
    {"network", 0x14140400, 0x14140500},
    {"Wi-Fi", 0x141E6008, 0x141E6009},
};

struct RegistryApi {
  sceRegMgrSetIntFn set_int;
  sceRegMgrGetStrFn get_str;
};

const RegistryApi *registry_api() {
  static RegistryApi api{};

  if (!api.set_int)
    api.set_int = (sceRegMgrSetIntFn)find_symbol({"libSceRegMgr.sprx"},
                                                 "sceRegMgrSetInt");

  if (!api.get_str)
    api.get_str = (sceRegMgrGetStrFn)find_symbol({"libSceRegMgr.sprx"},
                                                 "sceRegMgrGetStr");

  if (api.set_int && api.get_str && sys_regmgr_call)
    return &api;

  hen_log(ERROR, "[DNS] The registry functions were not found");

  return nullptr;
}

bool read_flag(const DnsProfile &profile, int &flag) {
  flag = -1;

  return !sceRegMgrGetInt_Hook(profile.flag_key, &flag) &&
         (flag == kDnsAutomatic || flag == kDnsManual);
}

bool has_address(const RegistryApi &api, const DnsProfile &profile) {
  char text[64]{};

  if (!api.get_str(profile.address_key, text, sizeof(text))) {
    text[sizeof(text) - 1] = 0;

    return text[0] && strcmp(text, "0.0.0.0");
  }

  int number = 0;

  return !sceRegMgrGetInt_Hook(profile.address_key, &number) && number;
}

bool write_flag(const RegistryApi &api, const DnsProfile &profile, int wanted) {
  int result = api.set_int(profile.flag_key, wanted);
  int now = -1;

  if (!result && read_flag(profile, now) && now == wanted) {
    hen_log(INFO, "[DNS] The %s DNS is now %s", profile.name,
            wanted == kDnsManual ? "manual" : "automatic");
    return true;
  }

  hen_log(ERROR, "[DNS] The %s DNS was not changed: %s, it reads %d",
          profile.name, sce_error(result).c_str(), now);

  return false;
}
}

bool manual_dns_enabled() {
  const RegistryApi *api = registry_api();

  if (!api)
    return false;

  for (const DnsProfile &profile : kProfiles) {
    int flag = 0;

    if (read_flag(profile, flag) && flag == kDnsManual &&
        has_address(*api, profile))
      return true;
  }

  return false;
}

bool set_manual_dns(bool manual) {
  const RegistryApi *api = registry_api();

  if (!api) {
    notify("The DNS setting is not available on this firmware");
    return false;
  }

  const int wanted = manual ? kDnsManual : kDnsAutomatic;
  int known = 0, usable = 0, changed = 0, failed = 0;

  for (const DnsProfile &profile : kProfiles) {
    int flag = 0;
    bool readable = read_flag(profile, flag);
    bool address = has_address(*api, profile);

    hen_log(INFO, "[DNS] %s: setting %d, address %s", profile.name, flag,
            address ? "saved" : "not saved");

    if (!readable)
      continue;

    ++known;

    if (!address)
      continue;

    ++usable;

    if (flag == wanted)
      continue;

    if (write_flag(*api, profile, wanted))
      ++changed;
    else
      ++failed;
  }

  if (!known) {
    notify("The console's DNS setting could not be read");
    return false;
  }

  if (!usable) {
    notify("No DNS address is saved yet. Enter one once in Settings > Network, "
           "then use this switch");
    return false;
  }

  if (failed) {
    notify("The DNS setting could not be changed");
    return false;
  }

  if (changed)
    notify("Primary DNS: %s. Reconnect to the network to use it",
           manual ? "Manual" : "Automatic");

  return true;
}

#endif
