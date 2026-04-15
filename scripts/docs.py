import griffe
from pathlib import Path
from collections import defaultdict
from jinja2 import Environment, FileSystemLoader

ROOT_PATH = Path(__file__).resolve().parents[1]
DOCS_PATH = ROOT_PATH / "docs"


class GraphResourceDecorator(griffe.Extension):
    def __init__(self) -> None:
        super().__init__()
        self.collectors = defaultdict(list)

    @staticmethod
    def _collector(args):
        return {
            "name": args[0].replace("'", ""),
            "help": args[1].value.replace("'", ""),
        }

    @staticmethod
    def _kind(arg):
        return {"kind": arg.value.canonical_name}

    @staticmethod
    def _icon(arg):
        return {"icon": arg.value.replace("'", "")}

    @staticmethod
    def _description(arg):
        return {"description": arg.value.replace("'", "")}

    @staticmethod
    def _edges(arg):
        edges = []
        for elem in arg.value.elements:
            edge = {}
            for arg in elem.arguments:
                value = (
                    arg.value.replace("'", "")
                    if isinstance(arg.value, str)
                    else arg.value.canonical_name
                )
                edge[arg.canonical_name] = value

            edges.append(edge)
        return {"edges": edges}

    def on_class_members(
        self,
        *,
        cls: griffe.Class,
        **kwargs,
    ) -> None:

        parsers = {
            "kind": self._kind,
            "description": self._description,
            "edges": self._edges,
            "icon": self._icon,
        }

        for decorator in cls.decorators:
            if decorator.callable_path.endswith("app.asset"):
                resource_as_dict = {}
                collector = self._collector(cls.module.members["app"].value.arguments)
                if "as_node" in cls.members:
                    annotation = cls["as_node"].annotation
                    if annotation != "None":
                        resource_as_dict["returns"] = {
                            "class": annotation.canonical_name,
                            "path": annotation.canonical_path,
                        }

                for args in decorator.value.arguments:
                    parser = parsers.get(args.canonical_name)
                    if parser:
                        result = parser(args)
                        resource_as_dict = {
                            **resource_as_dict,
                            **result,
                            "class": cls.name,
                            "path": cls.path,
                        }

                self.collectors[collector["name"]].append(resource_as_dict)


class CustomCollectorDocs:
    def __init__(
        self,
        name: str,
        graph_resources: list[dict],
        template_dir: Path = Path("scripts/templates"),
    ):
        self.name = name
        self.graph_resources = graph_resources
        self.template_dir = ROOT_PATH / template_dir
        self.env = Environment(loader=FileSystemLoader(template_dir))

    @property
    def collector(self) -> str:
        template = self.env.get_template("source.md.j2")
        for res in self.graph_resources:
            print(res["class"], res.get("icon"))
        result = template.render(name=self.name, graph_resources=self.graph_resources)
        return result

    @property
    def resources(self) -> str:
        template = self.env.get_template("resources.md.j2")
        result = template.render(name=self.name)
        return result

    @property
    def resource_properties(self) -> list[dict[str, str]]:
        results = []
        template = self.env.get_template("asset.md.j2")
        for graph_resource in self.graph_resources:
            result = template.render(graph_resource=graph_resource)
            results.append({**graph_resource, "render": result})
        return results

    @staticmethod
    def safe_create(base_dir: Path, target_dir: Path, parents: bool = False) -> None:
        if target_dir.resolve().is_relative_to(base_dir.resolve()):
            target_dir.mkdir(parents=parents, exist_ok=True)

        else:
            raise ValueError(f"Detected path traversal attempt for {str(target_dir)}")

    @staticmethod
    def safe_write(base_dir: Path, target_dir: Path, text: str) -> None:
        if target_dir.resolve().is_relative_to(base_dir.resolve()):
            target_dir.write_text(text)

        else:
            raise ValueError(f"Detected path traversal attempt for {str(target_dir)}")

    def to_markdown(self, output_path: Path):
        self.safe_create(DOCS_PATH, (output_path / "assets"), parents=True)
        (output_path / "source.md").write_text(self.collector)
        (output_path / "resources.md").write_text(self.resources)

        for resource in self.resource_properties:
            resource_path = output_path / "assets" / f"{resource["class"]}.md"
            self.safe_write(DOCS_PATH, resource_path, resource["render"])


# def on_startup(command, dirty):
ext = GraphResourceDecorator()
extensions = griffe.load_extensions(ext)
griffe.load(
    "openhound_aws",
    extensions=extensions,
    resolve_aliases=True,
    resolve_external=True,
)

for name, values in ext.collectors.items():
    output_path = ROOT_PATH / "docs" / "sources" / name
    collector = CustomCollectorDocs(name, graph_resources=values)
    collector.to_markdown(output_path=output_path)
