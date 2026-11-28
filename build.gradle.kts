plugins {
    kotlin("jvm") version "2.2.20" apply false
    kotlin("plugin.serialization") version "2.2.20" apply false
}

// group and version come from gradle.properties (or -P, as JitPack does)
allprojects {
    repositories { mavenCentral() }
}
