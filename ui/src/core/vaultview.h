#pragma once

#include <QJsonObject>

/** How the vaults and the applications are shown: what each one says, how serious it is and its place in the list. */
namespace VaultView
{
/** Adds to what the engine answers ("vaults") what the page says of each thing, in "vaults" and "apps", already in order. */
QJsonObject from(const QJsonObject &answer);
}
