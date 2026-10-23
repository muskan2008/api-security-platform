// Developer project pipeline with an API security stage.
//
//   Checkout -> Build -> API Security Scan (uploads the OpenAPI YAML to the platform)
//
// The scan stage prints the dashboard and test-result URLs returned by the backend, publishes
// the JUnit results in Jenkins "Test Results", attaches an "API Security Dashboard" build link
// and archives the HTML/PDF/JSON reports.
//
// Jenkins setup: credential `asp-ci-api-key` (Secret text = a CI_API_KEYS value of the platform).
// Plugins: Pipeline, Git, Credentials Binding, JUnit, HTML Publisher, Timestamper.
// Works on Linux (sh) and Windows (bat) agents that have Python 3.

def runCommand(String unixCommand, String windowsCommand) {
    if (isUnix()) {
        return sh(returnStatus: true, script: unixCommand)
    }
    return bat(returnStatus: true, script: "@echo off\r\n${windowsCommand}\r\nexit /b %ERRORLEVEL%")
}

def systemPython() {
    return env.ASP_PYTHON ?: (isUnix() ? 'python3' : 'py -3')
}

pipeline {
    agent any
    options {
        timestamps()
        disableConcurrentBuilds()
        timeout(time: 30, unit: 'MINUTES')
        buildDiscarder(logRotator(numToKeepStr: '20'))
    }
    parameters {
        string(name: 'PLATFORM_URL', defaultValue: env.ASP_PLATFORM_URL ?: 'https://security.example.com',
               description: 'API Security Platform origin (HTTPS in shared environments).')
        string(name: 'TARGET_URL', defaultValue: env.ASP_TARGET_URL ?: 'http://vulnerable-api:8001',
               description: 'Deployed test environment of this project, as reachable FROM THE SCANNER.')
        string(name: 'SPEC_FILE', defaultValue: 'vulnerable-api/openapi.yaml',
               description: 'OpenAPI YAML/JSON in this repository, uploaded to the scanner.')
        choice(name: 'FAIL_ON_SEVERITY', choices: ['high', 'critical', 'medium', 'low'],
               description: 'Findings at or above this severity make the build UNSTABLE.')
    }
    stages {
        stage('Checkout') {
            steps {
                script {
                    if (env.ASP_DEMO_SOURCE_DIR) {
                        // Local demo without a Git server: copy the project from a folder.
                        String copy = "-c \"import shutil,sys; [shutil.copytree(sys.argv[1]+'/'+d, d, dirs_exist_ok=True) for d in ('vulnerable-api','scripts')]\""
                        int copied = runCommand("${systemPython()} ${copy} \"\$ASP_DEMO_SOURCE_DIR\"",
                                                "${systemPython()} ${copy} \"%ASP_DEMO_SOURCE_DIR%\"")
                        if (copied != 0) { error('Could not copy demo project sources') }
                    } else {
                        checkout scm
                    }
                }
            }
        }
        stage('Build') {
            steps {
                script {
                    // The developer's normal build. Here: compile the service and sanity-check the spec.
                    String check = "-c \"import sys; t=open(sys.argv[1], encoding='utf-8').read(); assert 'openapi' in t or 'swagger' in t\" \"${params.SPEC_FILE}\""
                    int built = runCommand(
                        "${systemPython()} -m py_compile vulnerable-api/app.py && ${systemPython()} ${check}",
                        "${systemPython()} -m py_compile vulnerable-api\\app.py && ${systemPython()} ${check}")
                    if (built != 0) { error('Build failed') }
                }
            }
        }
        stage('API Security Scan') {
            steps {
                script {
                    int ready = runCommand(
                        "${systemPython()} -m venv .scan-venv && .scan-venv/bin/python -m pip install -q --disable-pip-version-check -r scripts/requirements-jenkins.txt",
                        "${systemPython()} -m venv .scan-venv && .scan-venv\\Scripts\\python.exe -m pip install -q --disable-pip-version-check -r scripts\\requirements-jenkins.txt")
                    if (ready != 0) { error('Could not prepare the scan client') }
                    String localHttp = env.ASP_ALLOW_LOCAL_HTTP == 'true' ? '--allow-local-http' : ''
                    String args = "--platform-url \"${params.PLATFORM_URL}\" --target-url \"${params.TARGET_URL}\" " +
                                  "--spec-file \"${params.SPEC_FILE}\" --fail-on-severity ${params.FAIL_ON_SEVERITY} " +
                                  "--output security-results ${localHttp}"
                    int code
                    withCredentials([string(credentialsId: 'asp-ci-api-key', variable: 'ASP_API_KEY')]) {
                        code = runCommand(".scan-venv/bin/python scripts/jenkins_scan.py ${args}",
                                          ".scan-venv\\Scripts\\python.exe scripts\\jenkins_scan.py ${args}")
                    }
                    if (fileExists('security-results/links.txt')) {
                        String links = readFile('security-results/links.txt')
                        echo links
                        def dashboard = links.readLines().find { it.startsWith('Dashboard:') }
                        if (dashboard) { currentBuild.description = dashboard.trim() }
                    }
                    if (code == 2) {
                        unstable('API security quality gate failed. See "API Security Dashboard" and "Test Results".')
                    } else if (code != 0) {
                        error('Security scan could not complete; see the console log and API Security Dashboard.')
                    }
                }
            }
        }
    }
    post {
        always {
            junit(testResults: 'security-results/junit.xml', allowEmptyResults: true, skipMarkingBuildUnstable: true)
            script {
                if (fileExists('security-results/dashboard.html')) {
                    publishHTML(target: [
                        allowMissing: false, alwaysLinkToLastBuild: true, keepAll: true,
                        reportDir: 'security-results', reportFiles: 'dashboard.html',
                        reportName: 'API Security Dashboard'
                    ])
                }
            }
            archiveArtifacts(artifacts: 'security-results/*', allowEmptyArchive: true)
        }
    }
}
