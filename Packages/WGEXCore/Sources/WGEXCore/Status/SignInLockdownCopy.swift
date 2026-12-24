// SPDX-License-Identifier: MIT

/// The one wording of the refusal to open a sign-in window under Lockdown, shared by the app and `wgex signin`.
public enum SignInLockdownCopy {
    /// What is true.
    public static let reason = "Lockdown is on, so there is no sign-in window."
    /// What to do about it.
    public static let nextStep = "Turn Lockdown off to sign in to this network, then turn it back on."
    /// The refusal as one message.
    public static let message = reason + " " + nextStep
}
