// Developer project pipeline: Build → Deploy to test → API Security Scan.
//
//   Deploy: builds the project's container image in Azure (az acr build) and rolls it out to its
//           test environment (Azure Container App), then waits until the new version answers.
//   API Security Scan: sends the project's OpenAPI YAML to the platform, waits for the scan,
//           prints the dashboard and test-result URLs and shows the findings in Jenkins "Test Results".
//
// Runs on every push to main (SCM polling). Jenkins needs: credential 'asp-ci-api-key' (Secret text,
// a project API key), the plugins Pipeline, Git, JUnit, Credentials Binding and Pipeline Utility Steps,
// and for Deploy the Azure CLI plus a managed identity allowed to deploy (see infra/jenkins).
pipeline {
    // Workspace on the container's local disk: faster than JENKINS_HOME's network share, normal file modes.
    agent { node { label 'built-in'; customWorkspace "/tmp/workspace/${env.JOB_NAME}" } }
    options {
        timeout(time: 30, unit: 'MINUTES')
        buildDiscarder(logRotator(numToKeepStr: '20'))
        disableConcurrentBuilds()
    }
    triggers {
        pollSCM('H/5 * * * *')
    }
    parameters {
        booleanParam(name: 'DEPLOY', defaultValue: true,
                     description: 'Build and deploy the project to its test environment before scanning')
        string(name: 'AZURE_RESOURCE_GROUP', defaultValue: 'aspplatform-rg', description: 'Resource group of the test environment')
        string(name: 'ACR_NAME', defaultValue: 'aspplatform859b7e', description: 'Azure Container Registry for the image')
        string(name: 'TARGET_APP', defaultValue: 'vulnerable-api', description: 'Container App running the project')
        string(name: 'PLATFORM_URL', defaultValue: 'https://aspplatform-app.ambitiousdune-c25513ca.centralindia.azurecontainerapps.io',
               description: 'API Security Platform address')
        string(name: 'TARGET_URL', defaultValue: 'http://vulnerable-api',
               description: 'Deployed API to scan, as reachable from the platform')
        string(name: 'SPEC_FILE', defaultValue: 'vulnerable-api/openapi.yaml',
               description: 'OpenAPI YAML in this repository')
        choice(name: 'FAIL_ON_SEVERITY', choices: ['high', 'critical', 'medium', 'low'],
               description: 'Findings at or above this severity make the build UNSTABLE')
    }
    // Explicit so shell steps also get the values on a job's very first build.
    environment {
        PLATFORM_URL = "${params.PLATFORM_URL}"
        TARGET_URL = "${params.TARGET_URL}"
        SPEC_FILE = "${params.SPEC_FILE}"
        FAIL_ON_SEVERITY = "${params.FAIL_ON_SEVERITY}"
        AZURE_RESOURCE_GROUP = "${params.AZURE_RESOURCE_GROUP}"
        ACR_NAME = "${params.ACR_NAME}"
        TARGET_APP = "${params.TARGET_APP}"
        AZURE_CONFIG_DIR = "/tmp/az-${env.BUILD_TAG}"
    }
    stages {
        stage('Build') {
            steps {
                // Replace with the project's real build (compile, unit tests, package).
                sh 'test -s "$SPEC_FILE" && echo "Build OK; API specification: $SPEC_FILE"'
            }
        }
        stage('Deploy to test') {
            when { expression { params.DEPLOY } }
            steps {
                sh '''
                    set -eu
                    az login --identity --client-id "$AZURE_CLIENT_ID" --output none
                    # The tag is the content hash of the project folder: unchanged code is not rebuilt or redeployed.
                    TAG=$(git rev-parse --short=12 HEAD:vulnerable-api)
                    IMAGE="$ACR_NAME.azurecr.io/asp-vulnerable-api:$TAG"
                    if az acr manifest show --name "asp-vulnerable-api:$TAG" --registry "$ACR_NAME" --output none 2>/dev/null; then
                        echo "Image $IMAGE already built"
                    else
                        cd vulnerable-api
                        az acr build --registry "$ACR_NAME" --image "asp-vulnerable-api:$TAG" --file Containerfile \
                            --build-arg PYTHON_IMAGE=mcr.microsoft.com/azurelinux/base/python:3.12 --output none .
                        cd ..
                    fi
                    CURRENT=$(az containerapp show -g "$AZURE_RESOURCE_GROUP" -n "$TARGET_APP" --query "properties.template.containers[0].image" -o tsv)
                    if [ "$CURRENT" = "$IMAGE" ]; then
                        echo "$TARGET_APP already runs $IMAGE"
                    else
                        echo "Deploying $IMAGE (was $CURRENT)"
                        az containerapp update -g "$AZURE_RESOURCE_GROUP" -n "$TARGET_APP" --image "$IMAGE" --output none
                    fi
                    # Wait until the new revision is ready and the API answers.
                    for i in $(seq 1 60); do
                        STATE=$(az containerapp show -g "$AZURE_RESOURCE_GROUP" -n "$TARGET_APP" \
                            --query "[properties.latestRevisionName, properties.latestReadyRevisionName]" -o tsv | sort -u | wc -l)
                        if [ "$STATE" = "1" ] && curl -fsS -o /dev/null "$TARGET_URL/openapi.yaml"; then
                            echo "Deployed: $TARGET_URL runs $IMAGE"; exit 0
                        fi
                        sleep 10
                    done
                    echo "New version did not become ready in time" >&2; exit 1
                '''
            }
        }
        stage('API Security Scan') {
            steps {
                script {
                    String platform = params.PLATFORM_URL.replaceAll('/+$', '')
                    if (!platform.startsWith('https://')) {
                        error('PLATFORM_URL must start with https://')
                    }
                    sh 'rm -rf security-results && mkdir security-results'
                    withCredentials([string(credentialsId: 'asp-ci-api-key', variable: 'ASP_API_KEY')]) {
                        // 1. Send the YAML file to the platform.
                        sh '''
                            set +x
                            curl -sS --fail-with-body --retry 3 -H "X-API-Key: $ASP_API_KEY" \
                              -F "spec_file=@$SPEC_FILE" -F "target_url=$TARGET_URL" \
                              -F "fail_on_severity=$FAIL_ON_SEVERITY" -F "job_name=$JOB_NAME" \
                              -F "build_number=$BUILD_NUMBER" -F "build_url=$BUILD_URL" \
                              "${PLATFORM_URL%/}/api/v1/webhook/jenkins/upload" -o security-results/queued.json
                        '''
                        def links = readJSON(file: 'security-results/queued.json').links
                        // Only send the API key back to the platform itself.
                        ['status', 'result', 'test_results', 'report_html', 'report_pdf'].each { name ->
                            if (!(links[name] instanceof String) || !links[name].startsWith(platform + '/')) {
                                error("Unexpected ${name} link from the platform")
                            }
                        }
                        echo "Scan queued. Dashboard (live): ${links.dashboard}"

                        // 2. Wait for the scan to finish.
                        withEnv(["STATUS_URL=${links.status}"]) {
                            timeout(time: 15, unit: 'MINUTES') {
                                waitUntil(initialRecurrencePeriod: 5000, quiet: true) {
                                    sh '''
                                        set +x
                                        curl -sS --fail-with-body --retry 3 -H "X-API-Key: $ASP_API_KEY" "$STATUS_URL" -o security-results/status.json
                                    '''
                                    return readJSON(file: 'security-results/status.json').status in ['completed', 'failed']
                                }
                            }
                        }

                        // 3. Download the result, test results (JUnit) and reports.
                        withEnv(["RESULT_URL=${links.result}", "JUNIT_URL=${links.test_results}",
                                 "HTML_URL=${links.report_html}", "PDF_URL=${links.report_pdf}"]) {
                            sh '''
                                set +x
                                get() { curl -sS --fail-with-body --retry 3 -H "X-API-Key: $ASP_API_KEY" "$1" -o "security-results/$2"; }
                                get "$RESULT_URL" result.json
                                get "$JUNIT_URL" junit.xml
                                get "$HTML_URL" report.html
                                get "$PDF_URL" report.pdf
                            '''
                        }
                        writeFile(file: 'security-results/links.txt',
                                  text: "Dashboard: ${links.dashboard}\nTest results: ${links.test_results}\nHTML report: ${links.report_html}\n")
                    }

                    def result = readJSON(file: 'security-results/result.json')
                    def summary = result.results.summary
                    echo """
===== API Security Scan =====
Scan ID:       ${result.scan_id}
Status:        ${result.status}
Findings:      ${summary.total_vulnerabilities} (critical ${summary.critical}, high ${summary.high}, medium ${summary.medium}, low ${summary.low})
Quality gate:  ${result.gate.passed ? 'PASSED' : 'FAILED'} (threshold ${result.gate.threshold}, ${result.gate.blocking_findings} blocking findings)
${readFile('security-results/links.txt')}============================="""
                    currentBuild.description = "Dashboard: ${result.links.dashboard}"
                    if (result.status != 'completed' || !result.results.errors.isEmpty()) {
                        error('The security scan did not complete cleanly; see the dashboard for errors.')
                    }
                    if (!result.gate.passed) {
                        unstable('API security quality gate failed: see Test Results and the dashboard.')
                    }
                }
            }
        }
    }
    post {
        always {
            junit(testResults: 'security-results/junit.xml', allowEmptyResults: true, skipMarkingBuildUnstable: true)
            archiveArtifacts(artifacts: 'security-results/links.txt,security-results/report.*', allowEmptyArchive: true)
            sh 'rm -rf "$AZURE_CONFIG_DIR"'
        }
    }
}
