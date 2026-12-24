//
// This file is a part of UERANSIM project.
// Patch (core5gaBssOss/UERANSIM, handover).
//
// See README, LICENSE, and CONTRIBUTING files for licensing details.
//

#pragma once

#include <cstdint>

namespace rrc
{

// The simulated cells do not announce a physical cell identity (0..1007, TS 38.211 7.4.2.1), so both sides
// take it from the NR Cell Identity.
inline long PhysicalCellIdOf(int64_t nci)
{
    return static_cast<long>(nci % 1008);
}

} // namespace rrc
