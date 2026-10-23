"""
OpenAPI/Swagger Specification Parser.
Parses API specifications to extract endpoints, parameters, and security information.
"""
import json
import yaml
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, field
from ..core.config import settings


@dataclass
class Parameter:
    """Represents an API parameter."""
    name: str
    location: str  # path, query, header, cookie
    required: bool = False
    param_type: str = "string"
    schema: Dict = field(default_factory=dict)


@dataclass
class ParsedEndpoint:
    """Represents a parsed API endpoint."""
    path: str
    method: str
    operation_id: Optional[str] = None
    summary: Optional[str] = None
    description: Optional[str] = None
    parameters: List[Parameter] = field(default_factory=list)
    request_body: Optional[Dict] = None
    responses: Dict = field(default_factory=dict)
    security: List[Dict] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)


@dataclass
class ParsedSpec:
    """Represents a fully parsed API specification."""
    title: str
    version: str
    base_url: str
    endpoints: List[ParsedEndpoint]
    security_schemes: Dict
    servers: List[str]
    format: str  # openapi3 or swagger2


class OpenAPIParser:
    """
    Parser for OpenAPI 3.x and Swagger 2.0 specifications.
    Extracts endpoint information for security testing.
    """

    def __init__(self):
        self.spec: Dict = {}
        self.format: str = ""

    def parse(self, content: str) -> ParsedSpec:
        """
        Parse an OpenAPI/Swagger specification.

        Args:
            content: JSON or YAML specification content

        Returns:
            ParsedSpec object with extracted information
        """
        if len(content.encode("utf-8")) > settings.MAX_SPEC_SIZE_BYTES:
            raise ValueError("Specification exceeds maximum allowed size")
        # Reject YAML aliases: compact documents must not expand into recursive graphs.
        try:
            if any(isinstance(token, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken))
                   for token in yaml.scan(content)):
                raise ValueError("YAML anchors and aliases are not supported")
        except yaml.YAMLError as exc:
            raise ValueError("Invalid specification YAML") from exc
        # Try parsing as YAML first (also handles JSON)
        try:
            self.spec = yaml.safe_load(content)
        except yaml.YAMLError:
            try:
                self.spec = json.loads(content)
            except json.JSONDecodeError as e:
                raise ValueError(f"Invalid specification format: {e}")

        if not isinstance(self.spec, dict):
            raise ValueError("Specification must be an object")
        paths = self.spec.get("paths", {})
        if not isinstance(paths, dict) or len(paths) > settings.MAX_ENDPOINTS:
            raise ValueError("Specification paths exceed MAX_ENDPOINTS or are invalid")
        methods = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}
        count = 0
        for path, operations in paths.items():
            if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
                raise ValueError("Specification paths must be relative API paths")
            if not isinstance(operations, dict):
                raise ValueError("Specification path operations must be objects")
            count += sum(key.lower() in methods for key in operations if isinstance(key, str))
            if settings.HARDENED_DEPLOYMENT:
                authorized = {value.strip().upper() for value in settings.SCAN_ALLOWED_METHODS.split(",")}
                if any(key.lower() in methods and key.upper() not in authorized
                       for key in operations if isinstance(key, str)):
                    raise ValueError("Specification contains HTTP methods not authorized by SCAN_ALLOWED_METHODS")
        if count > settings.MAX_ENDPOINTS:
            raise ValueError("Specification operations exceed MAX_ENDPOINTS")
        # Detect format
        self.format = self._detect_format()

        # Extract information based on format
        if self.format == "openapi3":
            return self._parse_openapi3()
        elif self.format == "swagger2":
            return self._parse_swagger2()
        else:
            raise ValueError(f"Unsupported specification format: {self.format}")

    def _detect_format(self) -> str:
        """Detect whether the spec is OpenAPI 3.x or Swagger 2.0."""
        if "openapi" in self.spec:
            version = str(self.spec.get("openapi", ""))
            if version.startswith("3."):
                return "openapi3"
        if "swagger" in self.spec:
            version = str(self.spec.get("swagger", ""))
            if version.startswith("2."):
                return "swagger2"
        return "unknown"

    def _parse_openapi3(self) -> ParsedSpec:
        """Parse OpenAPI 3.x specification."""
        info = self.spec.get("info", {})
        servers = self.spec.get("servers", [])

        # Get base URL
        base_url = ""
        if servers:
            base_url = servers[0].get("url", "")

        # Parse security schemes
        components = self.spec.get("components", {})
        security_schemes = components.get("securitySchemes", {})

        # Parse endpoints
        endpoints = self._parse_paths_openapi3()

        return ParsedSpec(
            title=info.get("title", "Untitled API"),
            version=info.get("version", "1.0.0"),
            base_url=base_url,
            endpoints=endpoints,
            security_schemes=security_schemes,
            servers=[s.get("url", "") for s in servers],
            format="openapi3"
        )

    def _parse_swagger2(self) -> ParsedSpec:
        """Parse Swagger 2.0 specification."""
        info = self.spec.get("info", {})
        host = self.spec.get("host", "")
        base_path = self.spec.get("basePath", "")
        schemes = self.spec.get("schemes", ["https"])

        # Construct base URL
        scheme = schemes[0] if schemes else "https"
        base_url = f"{scheme}://{host}{base_path}" if host else ""

        # Parse security definitions
        security_schemes = self.spec.get("securityDefinitions", {})

        # Parse endpoints
        endpoints = self._parse_paths_swagger2()

        return ParsedSpec(
            title=info.get("title", "Untitled API"),
            version=info.get("version", "1.0.0"),
            base_url=base_url,
            endpoints=endpoints,
            security_schemes=security_schemes,
            servers=[base_url] if base_url else [],
            format="swagger2"
        )

    def _parse_paths_openapi3(self) -> List[ParsedEndpoint]:
        """Parse paths from OpenAPI 3.x specification."""
        endpoints = []
        paths = self.spec.get("paths", {})

        for path, path_item in paths.items():
            # Handle path-level parameters
            path_params = path_item.get("parameters", [])

            for method in ["get", "post", "put", "delete", "patch", "head", "options"]:
                if method not in path_item:
                    continue

                operation = path_item[method]

                # Parse parameters
                op_params = operation.get("parameters", [])
                all_params = path_params + op_params
                parameters = [self._parse_parameter_openapi3(p) for p in all_params]

                # Parse request body
                request_body = None
                if "requestBody" in operation:
                    request_body = self._parse_request_body_openapi3(
                        operation["requestBody"]
                    )

                endpoint = ParsedEndpoint(
                    path=path,
                    method=method.upper(),
                    operation_id=operation.get("operationId"),
                    summary=operation.get("summary"),
                    description=operation.get("description"),
                    parameters=parameters,
                    request_body=request_body,
                    responses=operation.get("responses", {}),
                    security=operation.get("security", self.spec.get("security", [])),
                    tags=operation.get("tags", [])
                )
                endpoints.append(endpoint)

        return endpoints

    def _parse_paths_swagger2(self) -> List[ParsedEndpoint]:
        """Parse paths from Swagger 2.0 specification."""
        endpoints = []
        paths = self.spec.get("paths", {})

        for path, path_item in paths.items():
            path_params = path_item.get("parameters", [])

            for method in ["get", "post", "put", "delete", "patch", "head", "options"]:
                if method not in path_item:
                    continue

                operation = path_item[method]

                # Parse parameters (including body)
                op_params = operation.get("parameters", [])
                all_params = path_params + op_params

                parameters = []
                request_body = None

                for p in all_params:
                    if p.get("in") == "body":
                        request_body = {
                            "required": p.get("required", False),
                            "schema": p.get("schema", {})
                        }
                    else:
                        parameters.append(self._parse_parameter_swagger2(p))

                endpoint = ParsedEndpoint(
                    path=path,
                    method=method.upper(),
                    operation_id=operation.get("operationId"),
                    summary=operation.get("summary"),
                    description=operation.get("description"),
                    parameters=parameters,
                    request_body=request_body,
                    responses=operation.get("responses", {}),
                    security=operation.get("security", self.spec.get("security", [])),
                    tags=operation.get("tags", [])
                )
                endpoints.append(endpoint)

        return endpoints

    def _parse_parameter_openapi3(self, param: Dict) -> Parameter:
        """Parse a parameter from OpenAPI 3.x format."""
        schema = param.get("schema", {})
        return Parameter(
            name=param.get("name", ""),
            location=param.get("in", ""),
            required=param.get("required", False),
            param_type=schema.get("type", "string"),
            schema=schema
        )

    def _parse_parameter_swagger2(self, param: Dict) -> Parameter:
        """Parse a parameter from Swagger 2.0 format."""
        return Parameter(
            name=param.get("name", ""),
            location=param.get("in", ""),
            required=param.get("required", False),
            param_type=param.get("type", "string"),
            schema=param
        )

    def _parse_request_body_openapi3(self, request_body: Dict) -> Dict:
        """Parse request body from OpenAPI 3.x format."""
        content = request_body.get("content", {})
        schema = {}

        # Prefer JSON content
        if "application/json" in content:
            schema = content["application/json"].get("schema", {})
        elif content:
            # Use first available content type
            first_content = list(content.values())[0]
            schema = first_content.get("schema", {})

        return {
            "required": request_body.get("required", False),
            "schema": schema,
            "description": request_body.get("description", "")
        }

    def resolve_reference(self, ref: str) -> Dict:
        """Resolve a $ref reference in the specification."""
        if not ref.startswith("#/"):
            return {}

        parts = ref[2:].split("/")
        result = self.spec

        for part in parts:
            if isinstance(result, dict) and part in result:
                result = result[part]
            else:
                return {}

        return result if isinstance(result, dict) else {}
