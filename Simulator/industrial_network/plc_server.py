import asyncio
from pymodbus.server import StartAsyncTcpServer
from pymodbus.datastore import(
    ModbusSequentialDataBlock,
    ModbusDeviceContext,
    ModbusServerContext
)

async def main():
    store=ModbusDeviceContext(
        hr=ModbusSequentialDataBlock(0,[0]*10)
    )
    context=ModbusServerContext(
        devices=store,
        single=True

    )
    print("PLC Modulus Server Started")
    print("Listening on 127.0.0.1:5020")
    await StartAsyncTcpServer(
        context=context,
        address=("127.0.0.1",5020)
    )
if __name__=="__main__":
    asyncio.run(main())