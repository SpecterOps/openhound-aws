import asyncio
import json

import httpx2
from pydantic import BaseModel, Field, computed_field

BASE_URI = "https://servicereference.us-east-1.amazonaws.com/v1/service-list.json"
FILE_NAME = "aws_actions.jsonl"


class Properties(BaseModel):
    is_list: bool = Field(alias="IsList")
    is_write: bool = Field(alias="IsWrite")


class Annotations(BaseModel):
    properties: Properties = Field(alias="Properties")


class Action(BaseModel):
    name: str = Field(alias="Name")
    annotations: Annotations = Field(alias="Annotations")

    @computed_field
    def is_write(self) -> float:  # converted to a `property` by `computed_field`
        return self.annotations.properties.is_write

    @computed_field
    def is_list(self) -> float:  # converted to a `property` by `computed_field`
        return self.annotations.properties.is_list


class ServiceActions(BaseModel):
    name: str = Field(alias="Name")
    actions: list[Action] = Field(alias="Actions")


class Service(BaseModel):
    service: str
    url: str
    modified: int


async def get_actions(
    service: Service, client: httpx2.AsyncClient, output_file
) -> None:
    response = await client.get(service.url)
    response.raise_for_status()
    service_actions = ServiceActions(**response.json())

    for action in service_actions.actions:
        item = {
            "service": service_actions.name,
            "action": action.name,
            "is_write": action.is_write,
            "is_list": action.is_list,
            "alias": f"{service_actions.name}:{action.name}",
        }
        output_file.write(json.dumps(item, ensure_ascii=False) + "\n")


async def get_services(output_file):
    async with httpx2.AsyncClient() as client:
        response = await client.get(BASE_URI)
        response.raise_for_status()
        tasks = [
            get_actions(Service(**service), client, output_file)
            for service in response.json()
        ]

        await asyncio.gather(*tasks)


async def main() -> None:
    with open(FILE_NAME, "w") as output_file:
        await get_services(output_file)


if __name__ == "__main__":
    asyncio.run(main())
