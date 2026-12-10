#ifndef BUILD_VARIANT
#define BUILD_VARIANT 1
#endif

__attribute__((noinline)) unsigned rig_fuse(unsigned reading) {
    unsigned residue = reading ^ (19u * BUILD_VARIANT);
    return (residue * 33u + reading) % 2071u;
}

__attribute__((noinline)) unsigned rig_trim(unsigned reading) {
    return ((reading * 13u) ^ (5u + BUILD_VARIANT)) % 1171u;
}

__attribute__((noinline)) unsigned rig_cycle(unsigned reading) {
    return (rig_fuse(reading) + rig_trim(reading)) % 1409u;
}
