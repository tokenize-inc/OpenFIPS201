import org.apache.tools.ant.taskdefs.condition.Os
import org.gradle.api.GradleException
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.tasks.Exec
import org.gradle.api.tasks.OutputDirectory

abstract class PrepareScriptTask extends Exec {

    @OutputDirectory
    abstract DirectoryProperty getOutputDir()

    PrepareScriptTask() {
        group = "javacard"
        description = "Invoke preparescript"
        workingDir project.layout.projectDirectory.dir('scripting')

        if (Os.isFamily(Os.FAMILY_WINDOWS)) {
            commandLine 'cmd.exe', '/d', '/c', '.venv\\Scripts\\python.exe', 'preparescript.py'
        } else if (Os.isFamily(Os.FAMILY_UNIX)) {
            def python_path = "which python3".execute().text.trim()
            if (new File(python_path).canExecute()) {
                commandLine python_path, 'preparescript.py'
            } else {
                throw new GradleException("Unable to execute Python interpreter at '$python_path'")
            }
        } else {
            throw new GradleException("Unsupported operating system")
        }

        outputDir.convention(
                project.layout.buildDirectory.dir("scripts/${name}")
        )
    }
}
