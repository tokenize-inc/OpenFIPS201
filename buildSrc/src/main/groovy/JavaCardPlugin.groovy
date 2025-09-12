import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.api.plugins.JavaPluginExtension
import org.gradle.api.provider.Provider
import org.gradle.api.tasks.JavaExec

class JavaCardPlugin implements Plugin<Project> {

    static String formatAid(String aid) {
        def aidBytes = aid.decodeHex()
        return aidBytes.collect {b ->  String.format("0x%02X", b) }.join(":")
    }

    @Override
    void apply(Project project) {
        def jce =
                project.extensions.create('javacard', JavaCardPluginExtension)

        // defaults
        jce.CAP.convention(false)
        jce.EXP.convention(false)
        jce.JCA.convention(false)
        jce.appletPath.convention(project.layout.buildDirectory.dir('applets'))
        jce.applets = project.container(JavaCardApplet)

        // register tasks
        project.tasks.register('extractJavaCardExportFiles', JavaCardExtractExportsTask)

        project.tasks.register('convert', JavaExec) {
            it.group = "javacard"
            it.description = "run the JavaCard converter"

            it.dependsOn("classes")
            it.dependsOn("extractJavaCardExportFiles")

            def jpe = project.extensions.findByType(JavaPluginExtension)
            def sourceSet = jpe.sourceSets.main

            def jcpe = project.extensions.findByType(JavaCardPluginExtension)
            def jcHome = jcpe.jcHome.get()

            it.outputs.dir(jcpe.appletPath.get())

            def extractedExportsDir =
                    project.tasks.named("extractJavaCardExportFiles", JavaCardExtractExportsTask).get().outputDir

            def converterExportPath = project.files(
                    jcHome.dir("api_export_files"),
                    extractedExportsDir.get()
            )

            it.mainClass.set('com.sun.javacard.converter.Main')

            it.doFirst {
                it.classpath(sourceSet.compileClasspath)
                it.classpath(jcHome.file("lib/jctasks.jar"))
                it.classpath(jcHome.file("lib/tools.jar"))

                it.systemProperty('jc.home', jcHome)

                it.args('-classdir', sourceSet.output.classesDirs.asPath)
                it.args('-exportpath', converterExportPath.asPath)
                it.args('-d', jcpe.appletPath.get())

                if (jcpe.CAP.get() || jcpe.EXP.get() || jcpe.JCA.get()) {
                    it.args('-out')
                    if (jcpe.CAP.get()) {
                        it.args('CAP')
                    }
                    if (jcpe.EXP.get()) {
                        it.args('EXP')
                    }
                    if (jcpe.JCA.get()) {
                        it.args('JCA')
                    }
                }

                it.args(jcpe.packageName.get())
                it.args(formatAid(jcpe.packageAid.get()))
                it.args(jcpe.packageVersion.getOrElse(project.version.toString()))

                jcpe.applets.configureEach { applet ->
                    it.args('-applet', formatAid(applet.appletAid), applet.appletName)
                }
            }
        }
    }
}
