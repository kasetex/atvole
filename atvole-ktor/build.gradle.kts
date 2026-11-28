plugins {
    kotlin("jvm")
    `java-library`
    `maven-publish`
}

val ktorVersion = "3.3.0"

dependencies {
    api(project(":atvole"))
    api("io.ktor:ktor-server-core:$ktorVersion")
    testImplementation(kotlin("test"))
    testImplementation("io.ktor:ktor-server-test-host:$ktorVersion")
}

kotlin {
    jvmToolchain(21)
    explicitApi()
}

java { withSourcesJar() }

publishing {
    publications { create<MavenPublication>("maven") { from(components["java"]) } }
}

tasks.test { useJUnitPlatform() }
