# Cameras and video recorders over ONVIF

ONVIF is a standard that most makers of network cameras and video recorders follow. InfraLedger
uses it to read what a camera is and how it is set up. It looks at no pictures, moves nothing and
changes nothing.

Tested with a video server that speaks ONVIF without a login. **Not yet tried on a real camera**,
or on one that asks for a login.

This is one of the ways to read a [device](devices.md).

## 1. Make a user for it

Do not use the camera's own admin. On the web page of the camera:

- Turn **ONVIF** on, if there is a setting for it. Many cameras have it off.
- Make a user with the lowest level that can sign in, often called **User**, **Viewer** or
  **Media user**. Many makers, such as Hikvision and Axis, keep a **separate list of users
  for ONVIF**: the user has to be on that one.

Some cameras tell their serial number or network card only to a user with more rights. The
connection test says what is missing.

## 2. Add it to InfraLedger

As an admin:

1. **Stored logins > Add a login**, kind **Username and password**.
2. **Sources > Add a source > Device**, with the address of the camera. If it is a source
   already, choose **Edit** on its page.
3. Under **ONVIF**, choose that login. The usual port is 80. Fill in another one if the camera
   uses it, such as 8000 or 8899. Ports 443 and 8443 are read over HTTPS, after you have looked at
   the certificate and trusted it.
4. The next page tries it.

For a recorder, the cameras behind it are not listed one by one. Add each as a device of its own
where it has its own address.

## What it shows

- Name, maker, model, serial number and firmware, and the location that is set there.
- Network ports with their address and network card.
- As of the last reading, the video streams with their size, coding and pictures a second.

## Good to know

- The password itself is never sent, only a value made from it. On a port without HTTPS, someone
  who can listen to the network can still try to guess the password from that. Use a long one that
  is used nowhere else, or HTTPS.
- That value depends on the time. InfraLedger asks the camera for its clock first, so a clock that
  is wrong does not matter.
- Cameras lock out who signs in wrongly too often. A login that was refused is not tried over and
  over: see [locks and alarms](devices.md#locks-and-alarms).
