import dbus, dbus.service, dbus.mainloop.glib
from gi.repository import GLib
dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
W = "org.kde.StatusNotifierWatcher"
class Watcher(dbus.service.Object):
    @dbus.service.method(W, in_signature="s")
    def RegisterStatusNotifierItem(self, item):
        print("tray item", item, flush=True)
    @dbus.service.method(dbus.PROPERTIES_IFACE, in_signature="ss", out_signature="v")
    def Get(self, interface, name):
        return self.GetAll(interface)[name]
    @dbus.service.method(dbus.PROPERTIES_IFACE, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        return {"IsStatusNotifierHostRegistered": True, "ProtocolVersion": dbus.Int32(0),
                "RegisteredStatusNotifierItems": dbus.Array([], signature="s")}
name = dbus.service.BusName(W, dbus.SessionBus())
Watcher(dbus.SessionBus(), "/StatusNotifierWatcher")
GLib.MainLoop().run()
