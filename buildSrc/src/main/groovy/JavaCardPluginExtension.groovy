import org.gradle.api.NamedDomainObjectContainer
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.provider.Property

// define configuration for the JavaCard plugin
abstract class JavaCardPluginExtension {

    abstract DirectoryProperty getJcHome()

    abstract DirectoryProperty getAppletPath()

    // Package
    abstract Property<String> getPackageName()
    abstract Property<String> getPackageAid()
    abstract Property<String> getPackageVersion()

    // Artifacts
    abstract Property<Boolean> getCAP()
    abstract Property<Boolean> getJCA()
    abstract Property<Boolean> getEXP()

    // Applets
    NamedDomainObjectContainer<JavaCardApplet> applets

    def applets(Closure configureClosure) {
        applets.configure(configureClosure)
    }
}
