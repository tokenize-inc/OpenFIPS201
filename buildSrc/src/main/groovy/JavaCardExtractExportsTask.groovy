import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.plugins.JavaPluginExtension
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.TaskAction

import java.util.jar.JarFile

abstract class JavaCardExtractExportsTask extends DefaultTask {

    @InputFiles
    abstract ConfigurableFileCollection getSourceFiles()

    @OutputDirectory
    abstract DirectoryProperty getOutputDir()

    JavaCardExtractExportsTask() {
        group = "javacard"
        description = "extracts EXP files needed to for the JavaCard Converter"
        outputDir.convention(
                project.layout.buildDirectory.dir("tmp/${name}"))

        def jpe = project.extensions.findByType(JavaPluginExtension)
        sourceFiles.setFrom(jpe.sourceSets.main.compileClasspath)
    }

    @TaskAction
    void action() {
        def extractedExportsDir = getOutputDir().get()
        println "Extracted Exports Path: ${extractedExportsDir}"
        getSourceFiles().filter( f -> f.name.endsWith('.jar')).forEach {
            println "Checking ${it.name} for EXP files"
            def jarFile = new JarFile(it)
            def entries = jarFile.entries()
            while (entries.hasMoreElements()) {
                def entry = entries.nextElement()
                if (entry.name.endsWith('.exp')) {
                    println " extracting ${entry.name}"
                    def f = extractedExportsDir.file(entry.name).asFile
                    f.parentFile.mkdirs()
                    def is = jarFile.getInputStream(entry)
                    def os = new FileOutputStream(f)
                    while (is.available() > 0) {
                        os.write(is.read())
                    }
                    os.close()
                    is.close()
                }
            }
            jarFile.close()
        }
    }
}
