// The theme's ceramic robot, built entirely in three.js. It fills its parent element.
import { useEffect, useRef } from 'react'
import * as THREE from 'three'
import { RoundedBoxGeometry } from 'three/addons/geometries/RoundedBoxGeometry.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js'
// Camera and pose for each view: [camera z, camera y, look-at y, body yaw, head yaw, pitch, roll]
const VIEWS = {
 intro: [11.6, 1.1, 0.55, -0.42, -0.6, 0.16, 0.22],
 close: [6.9, 1.95, 1.72, -0.2, -0.06, 0.04, 0],
}
function roundedRect(path, w, h, r) {
 const x = -w / 2
 const y = -h / 2
 path.moveTo(x + r, y)
 path.lineTo(x + w - r, y)
 path.quadraticCurveTo(x + w, y, x + w, y + r)
 path.lineTo(x + w, y + h - r)
 path.quadraticCurveTo(x + w, y + h, x + w - r, y + h)
 path.lineTo(x + r, y + h)
 path.quadraticCurveTo(x, y + h, x, y + h - r)
 path.lineTo(x, y + r)
 path.quadraticCurveTo(x, y, x + r, y)
 return path
}
// Stretch the texture once across the whole shape 
function fitUvs(geometry, w, h) {
    const pos = geometry.attributes.position
    const uv = geometry.attributes.uv
    for (let i = 0; i < pos.count; i++) uv.setXY(i, pos.getX(i) / w + 0.5,
   pos.getY(i) / h + 0.5)
    return geometry
   }
   function frame(w, h, r, iw, ih, ir, depth, bevel) {
    const shape = roundedRect(new THREE.Shape(), w, h, r)
    shape.holes.push(roundedRect(new THREE.Path(), iw, ih, ir))
    const geometry = new THREE.ExtrudeGeometry(shape, {
    depth, bevelEnabled: true, bevelThickness: bevel, bevelSize: bevel,
   bevelSegments: 5, curveSegments: 20,
    })
    return fitUvs(geometry, w + bevel * 2, h + bevel * 2)
   }
   function ringTexture() {
    const canvas = document.createElement('canvas')
    canvas.width = canvas.height = 512
    const g = canvas.getContext('2d')
    const gradient = g.createConicGradient(-0.6, 256, 256)
    ;['#ff3d8b', '#ff5a5f', '#ff8a3d', '#ffb347', '#ff8a3d', '#ff5a5f',
   '#ff3d8b'].forEach((c, i) =>
    gradient.addColorStop(i / 6, c))
    g.fillStyle = gradient
    g.fillRect(0, 0, 512, 512)
    const texture = new THREE.CanvasTexture(canvas)
    texture.colorSpace = THREE.SRGBColorSpace
    return texture
   }
   function drawFace(g, mode, alpha, squash, t) {
    g.shadowBlur = 0
    g.globalAlpha = 1
    g.fillStyle = '#000'
    g.fillRect(0, 0, 512, 512)
    g.globalAlpha = alpha
    g.fillStyle = g.strokeStyle = '#fff'
    g.shadowColor = '#fff'
    g.shadowBlur = 18
    if (mode === 'happy') { 
        g.lineWidth = 20
 g.lineCap = 'round'
 for (const x of [192, 320]) {
 g.beginPath()
 g.arc(x, 278, 38, Math.PI * 1.1, Math.PI * 1.9)
 g.stroke()
 }
 return
 }
 // While scanning, the eyes sweep from side to side as if reading
 const dx = mode === 'scan' ? Math.sin(t * 2.2) * 46 : 0
 for (const [x, y] of [[196, 262], [316, 252]]) {
 g.beginPath()
 g.ellipse(x + dx, y, 30, 38 * squash * (mode === 'scan' ? 0.72 : 1), 0,
0, Math.PI * 2)
 g.fill()
 }
}
function buildRobot(faceTexture, ringMap) {
 const physical = (color, roughness, extra) =>
 new THREE.MeshPhysicalMaterial({ color, roughness, clearcoat: 0.45,
clearcoatRoughness: 0.3, ...extra })
 const standard = (color, roughness = 0.55, metalness = 0.3) =>
 new THREE.MeshStandardMaterial({ color, roughness, metalness })
 const shell = physical('#eeebe6', 0.38)
 const light = physical('#f8f6f2', 0.34)
 const joint = standard('#1b1b1f')
 const deep = standard('#0f0f12')
 const ringMat = new THREE.MeshPhysicalMaterial({
 color: '#cccccc', envMapIntensity: 0.6, map: ringMap, emissiveMap:
ringMap, emissive: '#ffffff', emissiveIntensity: 0.22, roughness: 0.5,
clearcoat: 0.35,
 })
 const add = (parent, geometry, material, x = 0, y = 0, z = 0, rotation) =>
{
 const mesh = new THREE.Mesh(geometry, material)
 mesh.position.set(x, y, z)
 if (rotation) mesh.rotation.set(...rotation)
 mesh.castShadow = mesh.receiveShadow = true
 parent.add(mesh)
 return mesh 
}
const box = (w, h, d, r) => new RoundedBoxGeometry(w, h, d, 5, r)
const ball = (r) => new THREE.SphereGeometry(r, 28, 20)
const tube = (r, h) => new THREE.CylinderGeometry(r, r, h, 32)
const root = new THREE.Group()
const upper = new THREE.Group() // everything above the legs bobs together
root.add(upper)
// Head, pivoting at the neck
const head = new THREE.Group()
head.position.y = 0.78
upper.add(head)
const skull = new THREE.Group()
skull.position.y = 0.78
head.add(skull)
add(skull, box(1.5, 1.42, 1.3, 0.2), shell)
add(skull, box(1.28, 1.14, 0.9, 0.12), joint, 0, 0, -0.27)
for (let i = 0; i < 26; i++) {
// A fixed spread of small "circuit" bars over the back and top
const a = (i * 0.618) % 1
const b = (i * 0.379) % 1
const onBack = i % 2 === 0
add(skull, new THREE.BoxGeometry(0.05 + a * 0.2, 0.025, 0.035), deep,
(a - 0.5) * 1.05, onBack ? (b - 0.5) * 0.95 : 0.715, onBack ? -0.725 :
-0.5 + b * 0.75)
}
add(skull, frame(1.5, 1.44, 0.3, 1.08, 1.02, 0.2, 0.1, 0.03), ringMat, 0,
0, 0.6)
add(skull, frame(1.1, 1.04, 0.21, 0.88, 0.82, 0.15, 0.05, 0.015), light, 0,
0, 0.62)
add(skull, fitUvs(new THREE.ShapeGeometry(roundedRect(new THREE.Shape(),
0.9, 0.84, 0.16), 20), 0.9, 0.84),
new THREE.MeshPhysicalMaterial({
color: '#000', roughness: 0.12, clearcoat: 1, emissive: '#ffffff',
emissiveMap: faceTexture, emissiveIntensity: 1.6,
}), 0, 0, 0.665)
for (const side of [-1, 1]) {
add(skull, tube(0.22, 0.14), light, side * 0.8, 0, 0, [0, 0, Math.PI /
2])
add(skull, tube(0.15, 0.06), shell, side * 0.89, 0, 0, [0, 0, Math.PI /
2])
}
add(skull, new THREE.TorusGeometry(0.2, 0.035, 12, 28, Math.PI), joint,
0.84, -0.22, -0.06, [0, Math.PI / 2, Math.PI])
 // Neck and torso
 add(upper, tube(0.2, 0.34), joint, 0, 0.7, 0)
 add(upper, box(1.22, 1.12, 0.92, 0.24), shell)
 add(upper, box(0.98, 0.14, 0.74, 0.06), light, 0, 0.53, 0)
 ;['#ff8a3d', '#ff5a5f', '#ff3d8b'].forEach((color, i) =>
 add(upper, ball(0.035), new THREE.MeshStandardMaterial({ color, emissive:
color, emissiveIntensity: 1.2 }), -0.11 + i * 0.11, 0.26, 0.455))
 for (const side of [-1, 1]) {
 add(upper, box(0.09, 0.3, 0.04, 0.018), deep, side * 0.2, -0.12, 0.455)
 add(upper, new THREE.TorusGeometry(0.075, 0.018, 10, 24, Math.PI), joint,
side * 0.2, 0.06, 0.46)
 }
 add(root, box(0.8, 0.2, 0.6, 0.08), joint, 0, -0.6, 0)
 // Arms
 const arms = [-1, 1].map((side) => {
 const shoulder = new THREE.Group()
 shoulder.position.set(side * 0.7, 0.3, 0)
 upper.add(shoulder)
 add(shoulder, ball(0.17), joint)
 add(shoulder, box(0.25, 0.44, 0.28, 0.1), shell, side * 0.07, -0.28, 0)
 add(shoulder, ball(0.115), joint, side * 0.07, -0.54, 0)
 const forearm = new THREE.Group()
 forearm.position.set(side * 0.07, -0.54, 0)
 shoulder.add(forearm)
 add(forearm, box(0.26, 0.38, 0.28, 0.1), light, 0, -0.26, 0)
 add(forearm, box(0.09, 0.17, 0.1, 0.04), light, -side * 0.15, -0.3, 0.1)
 return { side, shoulder, forearm }
 })
 // Legs
 for (const side of [-1, 1]) {
 add(root, ball(0.15), joint, side * 0.27, -0.7, 0)
 add(root, box(0.34, 0.4, 0.38, 0.11), shell, side * 0.28, -0.96, 0)
 add(root, tube(0.1, 0.14), joint, side * 0.28, -1.2, 0)
 add(root, box(0.4, 0.19, 0.56, 0.08), light, side * 0.28, -1.32, 0.06)
 }
 return { root, upper, head, arms }
} 
export default function Robot({ view = 'intro', face = 'eyes' }) {
    const holder = useRef(null)
    const wanted = useRef({ view, face })
    useEffect(() => {
    wanted.current = { view, face }
    }, [view, face])
    useEffect(() => {
    const element = holder.current
    let renderer
    try {
    renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true })
    } catch {
    return undefined // no WebGL: the page still works without the robot
    }
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2))
    renderer.toneMapping = THREE.ACESFilmicToneMapping
    renderer.toneMappingExposure = 1.05
    renderer.shadowMap.enabled = true
    renderer.shadowMap.type = THREE.PCFSoftShadowMap
    element.appendChild(renderer.domElement)
    const scene = new THREE.Scene()
    const pmrem = new THREE.PMREMGenerator(renderer)
    const environment = pmrem.fromScene(new RoomEnvironment(renderer), 0.04)
    scene.environment = environment.texture
    const camera = new THREE.PerspectiveCamera(30, 1, 0.1, 60)
    scene.add(new THREE.HemisphereLight('#fff6ee', '#d9d2c8', 0.7))
    const key = new THREE.DirectionalLight('#fff3e6', 1.7)
    key.position.set(-3, 5, 4)
    key.castShadow = true
    key.shadow.mapSize.set(1024, 1024)
    key.shadow.radius = 6
    key.shadow.bias = -0.0005
    const rim = new THREE.DirectionalLight('#fff0e6', 1.2)
    rim.position.set(4, 2, -4)
    const fill = new THREE.PointLight('#ff9a6a', 2.2, 6)
    fill.position.set(-3.2, 1.2, 0.6)
    scene.add(key, rim, fill)
    const faceCanvas = document.createElement('canvas')
    faceCanvas.width = faceCanvas.height = 51
    const pen = faceCanvas.getContext('2d')
 const faceTexture = new THREE.CanvasTexture(faceCanvas)
 faceTexture.colorSpace = THREE.SRGBColorSpace
 const ringMap = ringTexture()
 const robot = buildRobot(faceTexture, ringMap)
 scene.add(robot.root)
 const pedestal = new THREE.Mesh(
 new THREE.BoxGeometry(1.7, 1.6, 1.7),
 new THREE.MeshStandardMaterial({ color: '#2a2928', roughness: 0.9 }),
 )
 pedestal.position.y = -2.22
 pedestal.rotation.y = -0.42
 pedestal.receiveShadow = true
 scene.add(pedestal)
 const calm = window.matchMedia('(prefers-reduced-motion:reduce)').matches
 const pose = [...VIEWS[wanted.current.view]]
 const pointer = { x: 0, y: 0, sx: 0, sy: 0 }
 const onMove = (event) => {
 pointer.x = (event.clientX / window.innerWidth) * 2 - 1
 pointer.y = (event.clientY / window.innerHeight) * 2 - 1
 }
 if (!calm) window.addEventListener('pointermove', onMove)
 let zoomOut = 1
 const resize = () => {
 const { clientWidth: w, clientHeight: h } = element
 if (!w || !h) return
 renderer.setSize(w, h)
 camera.aspect = w / h
 camera.updateProjectionMatrix()
 zoomOut = w / h < 0.95 ? Math.min(1.7, 0.95 / (w / h)) : 1
 }
 const observer = new ResizeObserver(resize)
 observer.observe(element)
 resize()
 let shown = wanted.current.face
 let alpha = 1
 let blinkAt = 2.5
 const clock = new THREE.Clock()
 renderer.setAnimationLoop(() => { 
    const t = clock.getElapsedTime()
 const target = VIEWS[wanted.current.view]
 for (let i = 0; i < pose.length; i++) pose[i] += (target[i] - pose[i])
* (calm ? 1 : 0.06)
 pointer.sx += (pointer.x - pointer.sx) * 0.06
 pointer.sy += (pointer.y - pointer.sy) * 0.06
 const [z, y, look, yaw, headYaw, pitch, roll] = pose
 camera.position.set(pointer.sx * 0.25, y - pointer.sy * 0.1, z *
zoomOut)
 camera.lookAt(0, look, 0)
 const still = calm ? 0 : 1
 robot.root.rotation.y = yaw + pointer.sx * 0.12
 robot.upper.position.y = Math.sin(t * 1.4) * 0.02 * still
 robot.head.rotation.set(
 pitch + pointer.sy * 0.18 + Math.sin(t * 0.9) * 0.02 * still,
 headYaw + pointer.sx * 0.45,
 roll + Math.sin(t * 0.7) * 0.02 * still,
 )
 for (const { side, shoulder, forearm } of robot.arms) {
 shoulder.rotation.set(Math.sin(t * 1.4 + side) * 0.05 * still, 0,
side * 0.16)
 forearm.rotation.x = -0.35 + Math.sin(t * 1.4 + side) * 0.06 * still
 }
 if (shown !== wanted.current.face) {
 shown = wanted.current.face
 alpha = 0
 }
 alpha = Math.min(1, alpha + 0.05)
 let squash = 1
 if (t > blinkAt) {
 const progress = (t - blinkAt) / 0.18
 if (progress >= 1) blinkAt = t + 2.5 + Math.random() * 3
 else squash = 1 - 0.9 * Math.sin(progress * Math.PI)
 }
 drawFace(pen, shown, alpha, calm ? 1 : squash, calm ? 0 : t)
 faceTexture.needsUpdate = true
 renderer.render(scene, camera)
 })
 return () => {
 renderer.setAnimationLoop(null) 
 observer.disconnect()
 window.removeEventListener('pointermove', onMove)
 scene.traverse((item) => {
 item.geometry?.dispose()
 item.material?.dispose()
 })
 for (const item of [faceTexture, ringMap, environment, pmrem,
renderer]) item.dispose()
 renderer.domElement.remove()
 }
 }, [])
 return <div className="robot" ref={holder} aria-hidden="true" />
}