// Password Manager feature: checks password strength and whether it has been breached (Layer 2). Modeled on WalletCheck.cpp.

#pragma once
#include <string>
#include <string_view>

namespace passwords {

enum class Strength { VeryWeak, Weak, Fair, Strong };
enum class BreachStatus { NotFound, Found, Unknown };

Strength checkStrength(std::string_view password);
const char* strengthLabel(Strength s);

// Never throws. Any network or parse problem returns Unknown.
BreachStatus checkBreached(std::string_view password);

// Plain status text suitable for showing in the UI.
std::string breachIndicator(BreachStatus s);

}  // namespace passwords